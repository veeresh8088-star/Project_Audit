# -*- coding: utf-8 -*-
"""What a PQC finding tells the client to do: its recommendation (one to three
sentences) and its developer steps (numbered), by what the algorithm does in
the evidence and the platform the evidence configures.

Without the AI recommendations ticked these are the report's text; with it
ticked they are the starting point the model is given (vapt/fixes.py).

The role decides the advice, not the algorithm's name alone:
  kex       key exchange: the "harvest now, decrypt later" target. Fixed by a
            hybrid ML-KEM group (FIPS 203), which needs TLS 1.3.
  sig       signatures / authentication: forgery after a quantum computer
            exists, nothing recorded today is exposed. Fixed by ML-DSA (FIPS
            204) when the CA and clients accept it -- not by swapping one
            quantum-vulnerable algorithm for another.
  pk        a public key whose use the evidence does not show: both.
  fallback  a classical group offered after a hybrid one, for older clients.
Classically weak algorithms (SSLv3, RC4, 3DES, SHA-1, CBC ...) get the
classical fix: no PQC standard replaces a hash or a cipher mode.

Only facts checked for this module are stated (2026-11-04): OpenSSL 3.5 adds
X25519MLKEM768 and offers it by default; OpenSSH has sntrup761x25519 (default
from 9.0) and mlkem768x25519-sha256 (9.9, default from 10.0); strongSwan 6.0
adds RFC 9370 additional key exchanges (ke1_mlkem768); PostgreSQL 18 takes a
TLS group list (ssl_groups); AWS KMS offers ML-DSA keys; CNSA 2.0 signing
dates; NIST IR 8547 (final, October 2026) dates. A version is named only
where it was checked.

Real-time discovery adds two platforms the evidence cannot show by itself (it
declares them, inventory/records.py): crypto calls in source code, and SQL
Server's keys. Checked 2026-11-06 on SQL Server 2022 (16.0.4305) and in Microsoft's
CREATE SYMMETRIC KEY reference: every symmetric algorithm but AES is deprecated
since SQL Server 2016 (TRIPLE_DES is refused above compatibility level 120); a
key's algorithm cannot be altered in place; CREATE ASYMMETRIC KEY takes RSA only
(ECDSA_P256 and ML_DSA_65 are refused); ALTER MASTER KEY REGENERATE leaves the
master key on AES_256. Nothing was found confirming post-quantum support in TDE
or Always Encrypted on a later version, so none is claimed.

Network devices and cloud, checked 2026-12-20 in the vendors' own documents:
FortiOS 7.6 `set addke1 36` (ML-KEM-768) in an IKEv2 phase 1; PAN-OS 11.2
post-quantum key exchange in the IKE crypto profile (RFC 9370); Cisco IOS XE
26.1 `pqc mlkem768 optional` in the IKEv2 proposal; F5 BIG-IP 17.5.1
X25519MLKEM768 in a cipher rule's DH groups; Windows Server 2025 with update
KB5099536 `Enable-TlsEccCurve -Name "X25519_MLKEM768" -Position 0` (off until
then); AWS load balancer policies with PQ in their name offer X25519MLKEM768.
Nothing was checked for Junos or other vendors, so no version is named for them.
"""
import re

# ── Platform: what the evidence configures ────────────────────────────────────
_PLATFORMS = [
    # Network devices first: their words are their own, and a device's config also holds SSH and TLS lines.
    ("cisco", re.compile(r"^[ \t]*(?:crypto (?:ikev[12]|isakmp|ipsec|map|pki)\b|ip ssh (?:server|version|dh)|ssh (?:cipher|key-exchange)\b|"
                         r"ssl (?:cipher|dh-group|server-version|ecdh-group)\b|ip http (?:secure|tls))", re.I | re.M)),
    ("fortios", re.compile(r"^[ \t]*(?:config vpn ipsec|config (?:vpn ssl settings|system global)|set dhgrp\b|"
                           r"set strong-crypto\b|set admin-https-ssl)", re.I | re.M)),
    ("panos", re.compile(r"ike-crypto-profiles|ipsec-crypto-profiles|ssl-tls-service-profile", re.I)),
    ("junos", re.compile(r"\b(?:set )?security (?:ike|ipsec) (?:proposal|policy|gateway)\b|\bset system services ssh\b", re.I)),
    ("f5", re.compile(r"\bltm (?:profile (?:client|server)-ssl|cipher (?:rule|group))\b", re.I)),
    ("openssh", re.compile(r"\b(?:sshd_config|ssh_config|KexAlgorithms|HostKeyAlgorithms|PubkeyAcceptedAlgorithms|"
                           r"openssh|HostKey\s)", re.I)),
    ("strongswan", re.compile(r"\b(?:strongswan|swanctl|ipsec\.conf|libreswan|conn\s+\S+|ike\s*=|esp\s*=|"
                              r"proposals\s*=|keyexchange\s*=)", re.I)),
    ("postgresql", re.compile(r"\b(?:postgresql|postgres|pg_hba|ssl_groups|password_encryption)\b", re.I)),
    ("mysql", re.compile(r"\b(?:mysqld|mysql|mariadb|my\.cnf|require_secure_transport)\b", re.I)),
    ("k8s", re.compile(r"\b(?:kind:\s*(?:Ingress|ConfigMap|Secret)|kubernetes\.io/tls|ingress-nginx|"
                       r"networking\.k8s\.io)", re.I)),
    ("haproxy", re.compile(r"\b(?:haproxy|ssl-default-bind|tune\.ssl\.)", re.I)),
    ("apache", re.compile(r"(?:\bSSLEngine\b|\bSSLProtocol\b|\bSSLCipherSuite\b|<VirtualHost|\bhttpd\b|"
                          r"\bSSLOpenSSLConfCmd\b)", re.I)),
    ("nginx", re.compile(r"\b(?:nginx|ssl_protocols|ssl_ciphers|ssl_ecdh_curve|ssl_certificate|server_name)\b", re.I)),
    ("kafka", re.compile(r"\b(?:kafka|ssl\.keystore\.location|ssl\.enabled\.protocols)\b", re.I)),
    ("java", re.compile(r"(?:server\.ssl\.|jdk\.tls\.|-Djavax\.net\.ssl|-Dhttps\.protocols|\bkeytool\b|"
                        r"\bspring\b|\.properties\b)", re.I)),
    ("windows", re.compile(r"\b(?:SCHANNEL|HKEY_LOCAL_MACHINE|HKLM|certutil)\b", re.I)),
    ("aws-kms", re.compile(r"\b(?:KeySpec|aws[_\s-]?kms|KeyUsage)\b", re.I)),
    ("gcp-kms", re.compile(r"\bcloudkms\b|/cryptoKeys/|CRYPTO_KEY_VERSION", re.I)),
    ("codesign", re.compile(r"\b(?:signtool|authenticode|jarsigner|code[\s_-]?signing|codesign)\b", re.I)),
    ("cert", re.compile(r"(?:Signature Algorithm|Subject Public Key Info|-----BEGIN CERTIFICATE|"
                        r"Public Key Algorithm)", re.I)),
]


def platform_of(text: str, filename: str = "") -> str:
    """The platform the evidence configures, or "" when none is recognised."""
    hay = f"{filename or ''}\n{text or ''}"
    for name, rx in _PLATFORMS:
        if rx.search(hay):
            return name
    return ""


_HYBRID_GROUP = "X25519MLKEM768"
_VERIFY_TLS = ("Confirm from a client with OpenSSL 3.5 or later: `openssl s_client -connect <host>:<port> "
               "-groups X25519MLKEM768{starttls}` succeeds only when the server accepts the hybrid group.")


def _verify(platform):
    st = {"mysql": " -starttls mysql", "postgresql": " -starttls postgres"}.get(platform, "")
    return _VERIFY_TLS.format(starttls=st)


# ── Key exchange ──────────────────────────────────────────────────────────────
_KEX_STEPS = {
    "nginx": ["Build or install nginx against OpenSSL 3.5 or later (it provides X25519MLKEM768).",
              "Set `ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;` (hybrid first, classical groups after it "
              "for older clients) and keep TLSv1.3 in `ssl_protocols`."],
    "apache": ["Run httpd's mod_ssl against OpenSSL 3.5 or later.",
               "Add `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:secp384r1` and keep TLSv1.3 in `SSLProtocol`."],
    "haproxy": ["Run HAProxy against OpenSSL 3.5 or later.",
                "List the hybrid group first on the TLS bind line, e.g. `curves X25519MLKEM768:X25519:P-256`, "
                "and do not cap the version below TLS 1.3 (`ssl-max-ver`)."],
    "openssh": ["Upgrade OpenSSH to 9.9 or later (mlkem768x25519-sha256; it is the default key exchange from 10.0).",
                "Set `KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256` "
                "and remove the finite-field `diffie-hellman-group*` methods.",
                "Restart sshd and check with `ssh -vv <host>`: the line `kex: algorithm:` names the method used."],
    "strongswan": ["Upgrade to strongSwan 6.0 or later, which adds RFC 9370 additional key exchanges.",
                   "Add ML-KEM to the IKE proposal, e.g. in swanctl.conf `proposals = "
                   "aes256gcm16-prfsha384-ecp384-ke1_mlkem768`, on both gateways.",
                   "Re-establish the tunnel and confirm the IKE SA lists the ML-KEM key exchange "
                   "(`swanctl --list-sas`)."],
    "postgresql": ["PostgreSQL 18 takes a TLS group list: set `ssl_groups = 'X25519MLKEM768:X25519'` with a server "
                   "built on OpenSSL 3.5 or later (earlier versions accept a single curve only).",
                   "Keep TLS 1.3 allowed (`ssl_min_protocol_version` no higher than TLSv1.3)."],
    "mysql": ["Find the TLS library MySQL is linked against (MySQL 8.0.30 or later: `SHOW GLOBAL STATUS LIKE "
              "'Tls_library_version'`) and move to one that offers X25519MLKEM768, such as OpenSSL 3.5 or later.",
              "Keep TLSv1.3 in `tls_version`."],
    "k8s": ["Use an ingress controller image built with OpenSSL 3.5 or later.",
            "For ingress-nginx set the ConfigMap key `ssl-ecdh-curve: \"X25519MLKEM768:X25519\"` and keep TLSv1.3 "
            "in `ssl-protocols`."],
    "java": ["Use a JDK whose TLS implementation offers X25519MLKEM768, or terminate TLS on a proxy that does.",
             "List the hybrid group first in `jdk.tls.namedGroups` and keep TLSv1.3 enabled."],
    "kafka": ["Brokers use the JVM's TLS: run them on a JDK that offers X25519MLKEM768 and list it first in "
              "`-Djdk.tls.namedGroups`.",
              "Keep TLSv1.3 in `ssl.enabled.protocols`."],
    "windows": ["Keep TLS 1.3 enabled in Schannel (Windows Server 2022 or later).",
                "On Windows Server 2025 with update KB5099536 or later, put the hybrid group first: "
                "`Enable-TlsEccCurve -Name \"X25519_MLKEM768\" -Position 0` (elevated PowerShell, or Group Policy); it "
                "is off by default. On older versions terminate external TLS on a proxy that offers X25519MLKEM768."],
    "f5": ["Run BIG-IP 17.5.1 or later (it offers X25519MLKEM768, in TLS 1.3 only).",
           "Create a cipher rule with the hybrid group: `create ltm cipher rule <name> cipher DEFAULT dh-groups "
           "X25519MLKEM768:DEFAULT signature-algorithms DEFAULT`, put it in a cipher group and select that group in "
           "the Client SSL profile."],
    "aws-elb": ["Choose a security policy with PQ in its name for the listener, e.g. "
                "`ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09` (it offers X25519MLKEM768 and keeps classical groups for "
                "older clients).",
                "Check the connection logs to see which clients still use a classical key exchange."],
}
# An IPsec gateway's own setting, where it was checked.
_IKE_STEPS = {
    "strongswan": _KEX_STEPS["strongswan"],
    "fortios": ["Run FortiOS 7.6 or later on both gateways and use IKEv2 (`set ike-version 2`): IKEv1 cannot carry ML-KEM.",
                "Add ML-KEM-768 beside the Diffie-Hellman group in phase 1 and phase 2: `set addke1 36`.",
                "Re-establish the tunnel; `diagnose vpn ike gateway list` then shows `PQC-KEM (IKE): yes`."],
    "panos": ["Run PAN-OS 11.2 or later and use IKEv2 on both gateways.",
              "In the IKE crypto profile enable post-quantum key exchange and set ML-KEM-768 in additional key exchange "
              "round 1; do the same in the IPsec crypto profile for rekeying.",
              "Commit, re-establish the tunnel and check the negotiated key exchange."],
    "cisco": ["On IOS XE 26.1 or later add `pqc mlkem768 optional` to the IKEv2 proposal on both routers and enable IKEv2 "
              "fragmentation; for ASA, Firepower and older IOS ask Cisco for the release that has it.",
              "Re-establish the tunnel; the IKEv2 SA then shows the ML-KEM-768 key exchange.",
              "When every peer has it, change `optional` to `required`."],
}
_IKE_GENERIC = ["Find the gateway's product and firmware version, and the release of it that supports RFC 9370 additional "
                "key exchanges with ML-KEM.",
                "Use IKEv2 (IKEv1 cannot carry ML-KEM) and add ML-KEM-768 beside the Diffie-Hellman group on both gateways.",
                "Re-establish the tunnel and confirm the IKE SA lists the ML-KEM key exchange."]
_SSH_GENERIC = ["Find the SSH software or firmware version, and the release of it that offers mlkem768x25519-sha256 (OpenSSH "
                "has it from 9.9) or sntrup761x25519-sha512.",
                "Put that method first in the key-exchange list and remove the `diffie-hellman-group*` methods.",
                "Until then, allow administration only from a management network or through a VPN that is already hybrid."]
_NETWORK_DEVICES = ("cisco", "fortios", "panos", "junos")
_KEY_STORES = ("aws-kms", "gcp-kms", "azure-kv", "vault", "hsm", "kmip")
_SSH_LINE = re.compile(r"\bssh\b|kex|host-?key", re.I)
_TLS_LINE = re.compile(r"\b(?:ssl|tls|https?)\b|cipher|\bgroups?:", re.I)


def _channel(platform, facts):
    """"tls", "ssh" or "ike": which protocol this key exchange belongs to. A network device has all three."""
    if platform in ("openssh", "ssh"):
        return "ssh"
    if platform in ("strongswan", "ipsec"):
        return "ike"
    if platform in _NETWORK_DEVICES:
        line = facts.get("line", "")
        return "ssh" if _SSH_LINE.search(line) else ("tls" if _TLS_LINE.search(line) and "dhgrp" not in line else "ike")
    return "tls"
_KEX_GENERIC = ["Find the TLS library or VPN/SSH software the service uses and its version.",
                "Move to a release that offers a hybrid ML-KEM key exchange (X25519MLKEM768 for TLS 1.3) and "
                "list it first, keeping a classical group after it for older clients."]


def _kex(platform, name, facts):
    if platform in _KEY_STORES:
        return (f"Stop protecting data keys with this {name} key: whoever keeps a copy of what it wrapped could open it once "
                f"a large quantum computer exists. Wrap them with a symmetric AES-256 key (quantum-resistant), or with "
                f"ML-KEM (FIPS 203) where the key store offers it.",
                ["List what this key encrypts or wraps, and which copies of it left your control.",
                 "Create an AES-256 key in the same store and re-wrap the data keys with it; use ML-KEM where a public key "
                 "is needed and the store offers it.",
                 "Disable this key for new encryption; delete it only after everything it protects is re-wrapped."])
    channel = _channel(platform, facts)
    if channel == "ike" and platform != "strongswan":
        return (f"Add an ML-KEM (FIPS 203) additional key exchange to the IKE proposal (RFC 9370) so the tunnel "
                f"keys no longer rest on {name} alone.", list(_IKE_STEPS.get(platform, _IKE_GENERIC)))
    if channel == "ssh" and platform != "openssh":
        return (f"Make the SSH key exchange hybrid post-quantum (ML-KEM, FIPS 203) instead of {name}.", list(_SSH_GENERIC))
    steps = list(_KEX_STEPS.get(platform, _KEX_GENERIC))
    if facts.get("tls13") is False and platform not in ("openssh", "strongswan"):
        steps.insert(0, "Enable TLS 1.3: a hybrid post-quantum group can only be negotiated in TLS 1.3.")
    if platform not in ("openssh", "strongswan"):
        steps.append(_verify(platform))
    rec = (f"Protect this key exchange against 'harvest now, decrypt later' by adding a hybrid post-quantum group "
           f"(ML-KEM, FIPS 203; for TLS {_HYBRID_GROUP}) in front of {name}. Keep a classical group after it "
           f"only for clients that cannot negotiate the hybrid yet.")
    if platform == "openssh":
        rec = (f"Make the SSH key exchange hybrid post-quantum (mlkem768x25519-sha256, ML-KEM per FIPS 203) "
               f"instead of {name}.")
    elif platform == "strongswan":
        rec = (f"Add an ML-KEM (FIPS 203) additional key exchange to the IKE proposal (RFC 9370) so the tunnel "
               f"keys no longer rest on {name} alone.")
    return rec, steps


# ── Signatures ────────────────────────────────────────────────────────────────
_CERT_SETTING = {
    "nginx": "the file in `ssl_certificate`",
    "apache": "the file in `SSLCertificateFile`",
    "haproxy": "the `crt` file on the bind line",
    "postgresql": "the file in `ssl_cert_file`",
    "mysql": "the file in `ssl_cert`",
}


def _sig(platform, name, facts):
    if facts.get("codesign"):
        return (f"Plan post-quantum code signing: CNSA 2.0 expects software and firmware signing to prefer "
                f"post-quantum signatures from 2025 and use them exclusively by 2030. Keep {name} for verifying "
                f"what is already signed.",
                ["List what this key signs and how long those signatures must stay valid.",
                 "Choose the post-quantum scheme: LMS/XMSS (NIST SP 800-208) for firmware, ML-DSA (FIPS 204) "
                 "otherwise; check that your HSM, KMS or signing service supports it.",
                 "Sign new releases with the post-quantum key alongside the current one until every verifier "
                 "accepts it."])
    if facts.get("ca"):
        return (f"Plan the CA's move to ML-DSA (FIPS 204): a CA key signs for years, so its replacement has to "
                f"start before the 2030 deprecation of {name} (NIST IR 8547).",
                ["Record the CA certificates (subject, key, expiry) in the cryptographic inventory.",
                 "Ask your CA software or vendor for its ML-DSA or composite (ML-DSA + classical) certificate "
                 "support and build a test hierarchy.",
                 "Issue post-quantum certificates once the relying clients accept them; keep the classical chain "
                 "until then."])
    if platform in ("openssh", "ssh") or (platform in _NETWORK_DEVICES and _SSH_LINE.search(facts.get("line", ""))):
        return (f"No change is needed on the {name} host key alone: protect sessions through the key exchange "
                f"first, and add an ML-DSA (FIPS 204) host key when your SSH software offers one.",
                ["Prefer `ssh-ed25519` host keys over RSA and ECDSA.",
                 "Make the key exchange hybrid (`mlkem768x25519-sha256`); that is what protects recorded sessions.",
                 "Add an ML-DSA host key when your SSH implementation supports it."])
    if platform == "aws-kms":
        return (f"Create ML-DSA keys for new signatures and keep {name} only to verify existing ones.",
                ["Create an AWS KMS key with key spec `ML_DSA_65` (signing algorithm `ML_DSA_SHAKE_256`).",
                 "Move new signing to it; keep the current key enabled for verification until its signatures "
                 "expire.",
                 "Give relying parties the new public key before switching."])
    if platform in _KEY_STORES:
        return (f"Create post-quantum signing keys (ML-DSA, FIPS 204) for new signatures where this key store offers them, and "
                f"keep {name} only to verify existing ones.",
                ["List what this key signs and how long those signatures must stay valid.",
                 "Check the key store's documentation for ML-DSA (Google Cloud KMS has it), and its version or plan if it "
                 "has none yet.",
                 "Move new signing to the ML-DSA key once every verifier accepts it; keep this key for verification."])
    if facts.get("suite"):
        # Named only by the cipher suites ("ECDHE-RSA-..."): the server accepts such a certificate, and which
        # one it presents is not in the evidence (the owner's Mozilla nginx config, 2026-11-06).
        if platform in ("java", "kafka"):
            find = ("Find the certificate the server presents (its keystore): `keytool -list -v -keystore <file>` "
                    "shows its key algorithm, key size and expiry.")
        else:
            find = (f"Find the certificate the server presents "
                    f"({_CERT_SETTING.get(platform, 'the certificate file the server is configured with')}): "
                    f"`openssl x509 -in <file> -noout -text` shows its public-key algorithm, key size and expiry.")
        return (f"The cipher suites accept {name} certificates; the certificate itself is not in this evidence. "
                f"Check which one the server presents, keep it for now (most clients do not yet accept ML-DSA "
                f"certificates) and plan its replacement with ML-DSA (FIPS 204) or a composite certificate before "
                f"the 2030 deprecation (NIST IR 8547).",
                [find,
                 "Record it (subject, issuer, key, expiry) in the cryptographic inventory.",
                 "Ask the issuing CA when it offers ML-DSA or composite certificates and which clients accept them.",
                 "Fix the key exchange first (hybrid ML-KEM): it protects recorded traffic, which a signature "
                 "change does not."])
    return (f"Keep the {name} certificate for now (most clients do not yet accept ML-DSA certificates) and plan "
            f"its replacement with ML-DSA (FIPS 204) or a composite certificate before the 2030 deprecation "
            f"(NIST IR 8547).",
            ["Record this certificate (subject, issuer, key, expiry) in the cryptographic inventory.",
             "Ask the issuing CA when it offers ML-DSA or composite certificates and which clients accept them.",
             "Fix the key exchange first (hybrid ML-KEM): it protects recorded traffic, which a signature "
             "change does not."])


# ── Classically weak ──────────────────────────────────────────────────────────
_PROTO_STEPS = {
    "nginx": "Set `ssl_protocols TLSv1.2 TLSv1.3;`.",
    "apache": "Set `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
    "haproxy": "Set `ssl-min-ver TLSv1.2` on the bind lines (or `ssl-default-bind-options ssl-min-ver TLSv1.2`).",
    "java": "Add the old versions to `jdk.tls.disabledAlgorithms` (e.g. `SSLv3, TLSv1, TLSv1.1`).",
    "kafka": "Set `ssl.enabled.protocols=TLSv1.2,TLSv1.3`.",
    "mysql": "Set `tls_version=TLSv1.2,TLSv1.3`.",
    "postgresql": "Set `ssl_min_protocol_version = 'TLSv1.2'`.",
    "windows": "Set `Enabled` to 0 (and `DisabledByDefault` to 1) under the SCHANNEL Protocols key of each old version.",
    "fortios": "In `config system global` set `set admin-https-ssl-versions tlsv1-2 tlsv1-3`; for the SSL VPN set "
               "`set ssl-min-proto-ver tls1-2` in `config vpn ssl settings`.",
    "panos": "In the SSL/TLS service profile set `min-version tls1-2` and `max-version max`.",
    "cisco": "On IOS set `ip http tls-version TLSv1.2` (or TLSv1.3 where the release has it); on ASA set "
             "`ssl server-version tlsv1.2`.",
    "f5": "Add `no-tlsv1` and `no-tlsv1.1` to the options of the Client SSL profile.",
    "aws-elb": "Choose a newer listener security policy, e.g. `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.",
}
_CIPHER_STEPS = {
    "nginx": "Use AEAD suites only, e.g. `ssl_ciphers ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:"
             "ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305;`.",
    "apache": "Use AEAD suites only in `SSLCipherSuite` (AES-GCM, CHACHA20-POLY1305).",
    "haproxy": "Use AEAD suites only in `ssl-default-bind-ciphers` (AES-GCM, CHACHA20-POLY1305).",
    "openssh": "Set `Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com,aes128-gcm@openssh.com,"
               "aes256-ctr,aes192-ctr,aes128-ctr`.",
    "strongswan": "Use AES-GCM in the ESP and IKE proposals, e.g. `aes256gcm16`.",
    "java": "Add the cipher to `jdk.tls.disabledAlgorithms`.",
    "fortios": "In `config system global` set `set strong-crypto enable` and `set ssl-static-key-ciphers disable`.",
    "f5": "Use AEAD suites only in the profile's cipher string or cipher group, e.g. `ECDHE+AES-GCM`.",
    "aws-elb": "Choose a listener security policy with AEAD suites only, e.g. `ELBSecurityPolicy-TLS13-1-2-Res-PQ-2025-09`.",
}


_TLS_ON = {
    "postgresql": "Set `ssl = on` with `ssl_cert_file` and `ssl_key_file` in postgresql.conf, reload, and change the `host` "
                  "lines of pg_hba.conf to `hostssl`.",
    "mysql": "Give the server a certificate (`ssl_cert`, `ssl_key`) and set `require_secure_transport = ON`.",
    "mssql": "In SQL Server Configuration Manager choose a certificate and set Force Encryption to Yes, then restart the "
             "service.",
    "redis": "In redis.conf set `tls-port 6379`, `port 0`, `tls-cert-file` and `tls-key-file` (Redis 6.0 or later, built "
             "with TLS).",
    "mongodb": "In mongod.conf set `net.tls.mode: requireTLS` and `net.tls.certificateKeyFile`.",
    "oracle": "Add a TCPS listener with a wallet, or turn on native network encryption: `SQLNET.ENCRYPTION_SERVER = REQUIRED` "
              "with AES256 in sqlnet.ora.",
    "cassandra": "In cassandra.yaml set `client_encryption_options` to `enabled: true` and `optional: false`, with a keystore.",
    "elasticsearch": "In elasticsearch.yml set `xpack.security.http.ssl.enabled: true` with a keystore (OpenSearch: "
                     "`plugins.security.ssl.http.enabled: true`).",
    "kafka": "Change the `PLAINTEXT` listener to `SSL` or `SASL_SSL` and give the brokers a keystore.",
    "java": "Set `server.ssl.enabled=true` with a keystore, or put the service behind a TLS proxy on the same host.",
}


def _weak(rule, role, platform, name, facts):
    p = platform
    if rule == "ikev1":
        return ("Move this tunnel to IKEv2: IKEv1 is deprecated (RFC 9395) and cannot carry a post-quantum key exchange.",
                ["Agree the change with the other gateway's owner: both sides switch in the same maintenance window.",
                 {"fortios": "Set `set ike-version 2` on the phase 1 interface.",
                  "strongswan": "Set `version = 2` for the connection in swanctl.conf (`keyexchange=ikev2` in ipsec.conf).",
                  "cisco": "Replace the `crypto isakmp` (or `crypto ikev1`) policy with an IKEv2 proposal, policy and profile.",
                  }.get(p, "Set the tunnel's IKE version to IKEv2 only."),
                 "Use AES-256-GCM with SHA-384, and add ML-KEM-768 where the firmware offers it (RFC 9370).",
                 "Re-establish the tunnel and confirm that only IKEv2 is used."])
    if rule == "no-tls":
        return ("Encrypt this traffic first: it is readable today. Turn on TLS 1.3 (with TLS 1.2 for older clients), and choose "
                "a hybrid post-quantum group while doing it.",
                [_TLS_ON.get(p, "Turn on TLS for the service with a certificate from your CA."),
                 "Move the clients to the encrypted port, then close the plain-text one.",
                 f"Offer {_HYBRID_GROUP} first where the TLS library has it (OpenSSL 3.5 or later), so the change is made once.",
                 "Test the port again to confirm it only answers in TLS."])
    if rule in ("sslv2", "sslv3", "tls10", "tls11", "gnutls-tls10", "winreg-schannel-tls10"):
        step = _PROTO_STEPS.get(p, "Disable the protocol version in the service's TLS settings.")
        return (f"Disable {name}; allow TLS 1.2 and TLS 1.3 only (NIST SP 800-52 Rev. 2).",
                [step, "Test old clients that still need it before the change, and retest after it."])
    if rule == "tls-null":
        return ("Remove the NULL cipher suites: they send the data unencrypted. Allow AES-GCM and ChaCha20-Poly1305 only.",
                [_CIPHER_STEPS.get(p, "Remove every suite with NULL in its name from the service's cipher list."),
                 "Retest the service after the change."])
    if rule == "tls-export":
        return ("Remove the EXPORT cipher suites: their 40- and 56-bit keys are broken in hours on ordinary hardware.",
                [_CIPHER_STEPS.get(p, "Remove every suite with EXPORT or EXP in its name from the service's cipher list."),
                 "Replace any 512-bit RSA or Diffie-Hellman key the service kept for them.",
                 "Retest the service after the change."])
    if rule == "tls-anon":
        return ("Remove the anonymous (anon / ADH / AECDH) cipher suites: the server proves no identity, so anyone on the path "
                "can sit between the two sides and read everything.",
                [_CIPHER_STEPS.get(p, "Remove every anonymous suite from the service's cipher list (in OpenSSL: `!aNULL`)."),
                 "Make sure the service presents a certificate, and retest after the change."])
    if rule == "block64":
        return (f"Stop using {name}: its 64-bit block leaks data in long connections (SWEET32). Use AES-GCM or "
                f"ChaCha20-Poly1305.",
                [_CIPHER_STEPS.get(p, "Remove the cipher from the service's or program's cipher list."),
                 "Encrypt again, with AES-256, data stored under the old cipher.", "Retest after the change."])
    if rule == "ecb-mode":
        return ("Stop using ECB mode: equal blocks of data give equal blocks of ciphertext, so patterns show. Use AES-GCM.",
                ["Change the cipher setting to an authenticated mode (AES-256-GCM).",
                 "Decrypt what was stored in ECB mode and encrypt it again in the new one.", "Retest after the change."])
    if rule in ("rc4", "des", "3des", "md5", "sha1", "hmac-sha1", "cbc-mode") and \
            _channel(p, facts) == "ike" and p != "strongswan" and role != "sig":
        return (f"Replace {name} in the VPN proposals with AES-256-GCM, or AES-256 with SHA-256 or stronger.",
                ["Change the phase 1 (IKE) and phase 2 (IPsec) proposals on both gateways in the same maintenance window.",
                 "Re-establish the tunnel and confirm the new algorithms in the security association."])
    if rule in ("rc4", "des", "3des"):
        step = _CIPHER_STEPS.get(p, "Remove the cipher from the service's cipher list; use AES-GCM or "
                                    "ChaCha20-Poly1305.")
        return (f"Remove {name} from the enabled ciphers and use AES-GCM or ChaCha20-Poly1305.",
                [step, "Retest the service after the change."])
    if rule == "cbc-mode":
        if p == "openssh":
            return ("Remove the CBC ciphers from SSH and use the CTR or GCM ciphers.",
                    [_CIPHER_STEPS["openssh"], "Restart sshd and confirm with `sshd -T | grep ciphers`."])
        return ("Prefer AEAD suites (AES-GCM, ChaCha20-Poly1305) and remove the CBC suites where clients allow; "
                "every TLS 1.3 suite is AEAD.",
                [_CIPHER_STEPS.get(p, "Remove the CBC suites from the TLS cipher list."),
                 "Keep TLS 1.3 enabled; retest the service after the change."])
    if rule == "hmac-sha1":
        if p == "openssh":
            return ("Replace HMAC-SHA1 with an HMAC-SHA2 MAC.",
                    ["Set `MACs hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,umac-128-etm@openssh.com`.",
                     "Restart sshd and confirm with `sshd -T | grep macs`."])
        if p == "strongswan":
            return ("Use SHA-2 integrity and PRF in the IPsec proposals (or an AES-GCM proposal, which needs no "
                    "separate integrity algorithm).",
                    ["Replace `sha1` with `sha256` or `sha384` (and `prfsha1` with `prfsha256`) in the IKE and ESP "
                     "proposals, or use `aes256gcm16`.",
                     "Apply on both gateways and re-establish the tunnel."])
        return ("Replace HMAC-SHA1 with HMAC-SHA256 or stronger.",
                ["Change the MAC setting to an HMAC-SHA2 algorithm.", "Retest the service after the change."])
    if rule == "ssh-rsa" and p != "openssh":
        return ("Stop accepting `ssh-rsa` (RSA with SHA-1); use `rsa-sha2-256`/`rsa-sha2-512`, ECDSA or `ssh-ed25519`.",
                ["Limit the host-key (and public-key) algorithms in the device's SSH settings to those; the RSA key itself can "
                 "stay if it is 2048 bits or more.",
                 "If the firmware offers no SHA-2 choice, plan its upgrade. Retest with an SSH client after the change."])
    if rule == "ssh-rsa":
        return ("Stop accepting `ssh-rsa` (RSA with SHA-1); use `ssh-ed25519` or `rsa-sha2-512`/`rsa-sha2-256`.",
                ["Set `HostKeyAlgorithms ssh-ed25519,rsa-sha2-512,rsa-sha2-256` and the same list in "
                 "`PubkeyAcceptedAlgorithms`.",
                 "Restart sshd; clients older than OpenSSH 7.2 cannot use RSA keys afterwards."])
    if rule in ("md5", "sha1"):
        if role == "password":
            if p == "postgresql":
                return ("Move password authentication from MD5 to SCRAM-SHA-256.",
                        ["Set `password_encryption = scram-sha-256` and reload.",
                         "Have each user set their password again so it is stored as SCRAM.",
                         "Change `md5` to `scram-sha-256` in pg_hba.conf and reload."])
            return (f"Stop using {name} for passwords; use a password hash such as scrypt, Argon2 or PBKDF2.",
                    ["Change the password hashing setting.", "Re-hash passwords at the users' next sign-in."])
        if role == "sig" and facts.get("codesign"):
            return (f"Sign with SHA-256 or stronger; {name} code signatures are no longer trusted.",
                    ["Re-sign the files with a SHA-256 (or stronger) digest, e.g. `signtool sign /fd SHA256 ...`.",
                     "Use a timestamp server with a SHA-256 timestamp."])
        if role == "sig":
            return (f"Re-issue the certificate with a SHA-256 (or stronger) signature; {name} signatures can be forged.",
                    ["Request a new certificate signed with SHA-256 or stronger from the CA.",
                     "Replace the certificate on every host that serves it."])
        return (f"Replace {name} with SHA-256 or stronger.",
                ["Change the hash setting to SHA-256 or SHA-384.", "Retest after the change."])
    return ("Replace the deprecated algorithm with a current one (AES-GCM, SHA-256 or stronger, TLS 1.2+).",
            ["Change the setting named in the evidence.", "Retest after the change."])


# ── Short keys and DH parameters ─────────────────────────────────────────────
def _short(platform, name, facts):
    bits = facts.get("bits")
    if platform == "strongswan":
        steps = ["Replace the 1024/1536-bit `modp` group with `ecp384` or `modp3072` now, on both gateways.",
                 "Then add ML-KEM as an additional key exchange (`ke1_mlkem768`, strongSwan 6.0 or later)."]
    elif platform == "openssh":
        steps = ["Remove `diffie-hellman-group1-sha1` (1024-bit) from `KexAlgorithms`.",
                 "Use `mlkem768x25519-sha256` (OpenSSH 9.9 or later) with `curve25519-sha256` as fallback."]
    elif _channel(platform, facts) == "ike":
        steps = ["Replace Diffie-Hellman groups 1, 2 and 5 with group 19, 20 or 21 (or 14 and above) now, on both gateways."] + \
                [_IKE_STEPS.get(platform, _IKE_GENERIC)[1].replace("Add", "Then add", 1)]
    elif _channel(platform, facts) == "ssh":
        steps = ["Remove the short method or key from the SSH settings (diffie-hellman-group1-sha1 is 1024-bit) and generate "
                 "host keys of at least 2048 bits (RSA), or Ed25519.", _SSH_GENERIC[0]]
    elif platform == "haproxy":
        steps = ["Raise `tune.ssl.default-dh-param` to 2048 or more, or remove the DHE suites altogether.",
                 "Prefer a hybrid ML-KEM group for TLS 1.3 (OpenSSL 3.5 or later)."]
    else:
        steps = ["Replace the key or group now with at least 2048 bits (RSA) or a 2048-bit+ / elliptic-curve "
                 "group (DH).",
                 "Plan the post-quantum replacement at the same time: ML-KEM for key exchange, ML-DSA for "
                 "signatures."]
    return (f"{name} is below 2048 bits and breakable today, before any quantum computer: replace it now "
            f"(NIST SP 800-131A Rev. 2 disallows it).", steps)


# ── TLS readiness gaps ────────────────────────────────────────────────────────
_TLS13_STEPS = {
    "nginx": "Set `ssl_protocols TLSv1.2 TLSv1.3;`.",
    "apache": "Set `SSLProtocol -all +TLSv1.2 +TLSv1.3`.",
    "java": "Set `server.ssl.enabled-protocols=TLSv1.2,TLSv1.3` (or add TLSv1.3 to `-Dhttps.protocols`).",
    "kafka": "Set `ssl.enabled.protocols=TLSv1.2,TLSv1.3`.",
    "mysql": "Set `tls_version=TLSv1.2,TLSv1.3`.",
    "postgresql": "Leave `ssl_max_protocol_version` empty or set it to TLSv1.3.",
    "haproxy": "Remove `ssl-max-ver TLSv1.2` (or set it to TLSv1.3).",
    "windows": "Enable TLS 1.3 under the SCHANNEL Protocols key (Windows Server 2022 or later).",
    "f5": "Allow TLS 1.3 in the Client SSL profile (remove `no-tlsv1.3` from its options).",
    "aws-elb": "Choose a listener security policy that has TLS 1.3 in its name.",
}


def _gap(kind, platform, name, facts):
    if kind == "tls13-off":
        return ("Enable TLS 1.3: until it is on, this service cannot negotiate a post-quantum key exchange, so "
                "every session relies on classical key exchange.",
                [_TLS13_STEPS.get(platform, "Enable TLS 1.3 in the service's TLS settings."),
                 ("Then offer the hybrid group X25519MLKEM768 from a JDK whose TLS supports it (or terminate TLS "
                  "on a proxy that does)." if platform in ("java", "kafka") else
                  "Then offer the hybrid group X25519MLKEM768 (a TLS library with ML-KEM, e.g. OpenSSL 3.5 or "
                  "later)."),
                 _verify(platform)])
    return ("Check whether this service already negotiates a hybrid post-quantum group: the configuration names "
            "none, so the answer depends on its TLS library (OpenSSL 3.5 and later offer X25519MLKEM768 by "
            "default).",
            ["Find the TLS library and version the service uses.",
             _verify(platform),
             "If the hybrid group is not accepted, upgrade the library or configure the group list "
             "(X25519MLKEM768 first)."])


# ── Discovered assets ─────────────────────────────────────────────────────────
_CERT_DUMP_LINE = re.compile(r"Signature Algorithm|Public Key Algorithm|Public-Key:")
_FIND = "Find every use: this asset's records list each file and line."
_AGILE = "Put the algorithm behind one function or setting, so the next change is one change (crypto-agility)."
_AGAIN = "Discover the repository again to confirm."


def _source_code(role, qs, name, facts):
    """A call in a repository's code: the fix is in the code, not in a server's settings."""
    line = facts.get("line", "")
    if line.startswith("private key:"):
        return (f"Take this {name} private key out of the repository and replace it: anyone who can read the "
                f"repository holds it. Plan the new key's post-quantum replacement too (ML-KEM, FIPS 203, for key "
                f"establishment; ML-DSA, FIPS 204, for signatures).",
                ["Generate a new key outside the repository and keep it in a secrets manager or HSM.",
                 "Stop using the old key everywhere it was deployed, and revoke any certificate issued for it.",
                 "Remove the file from the repository and from its history.",
                 "Record the new key in the cryptographic inventory."])
    if facts.get("bits") and facts["bits"] < 2048:
        return (f"Raise this {name} key to at least 2048 bits now: below that it is breakable today, before any "
                f"quantum computer. Then plan its post-quantum replacement.",
                [_FIND, "Generate new keys at 2048 bits or more, and retire the keys already issued.", _AGILE, _AGAIN])
    if qs == "WEAK":
        if role == "protocol":
            return (f"Stop allowing {name} in this code: require TLS 1.2 or later, and prefer TLS 1.3 (a post-quantum "
                    f"key exchange needs it).",
                    [_FIND, "Set the minimum version to TLS 1.2 in the TLS settings this code builds.", _AGAIN])
        if role == "password":
            return (f"Stop using {name} for passwords: store them with a slow password hash (Argon2id, scrypt, or "
                    f"PBKDF2 with HMAC-SHA-256).",
                    [_FIND, "Rehash each password at the user's next sign-in.", _AGAIN])
        if role == "mac":
            return (f"Move {name} to HMAC-SHA-256: it is not broken, but it is deprecated.",
                    [_FIND, "Change both sides together, or accept both during the change.", _AGAIN])
        if role == "mode":
            return ("Use an authenticated mode (AES-GCM) instead of CBC here. If CBC must stay, authenticate the "
                    "ciphertext (encrypt-then-MAC).",
                    [_FIND, "Decrypt what the old mode protected and encrypt it again in the new one.", _AGAIN])
        if role == "sig":
            return (f"Stop signing with {name}: use SHA-256 or stronger.",
                    [_FIND, "Sign again whatever must stay valid.", _AGAIN])
        if role == "hash":
            return (f"Replace {name} with SHA-256 or stronger wherever the result protects something (signatures, "
                    f"integrity, tokens). A checksum with no security role can stay: record that decision.",
                    [_FIND, "Decide for each use: security (replace it) or a plain checksum (record why it stays).",
                     _AGAIN])
        return (f"Replace {name} in this code with AES-GCM or ChaCha20-Poly1305.",
                [_FIND, "Decrypt what the old cipher protected and encrypt it again with the new one.", _AGAIN])
    if role == "kex":
        return (f"Replace this {name} key exchange with a hybrid post-quantum one (ML-KEM, FIPS 203, beside a classical "
                f"group), using a crypto library that provides it: data exchanged today can be recorded and decrypted "
                f"later.",
                [_FIND, _AGILE,
                 "Check your crypto library's documentation for ML-KEM (in TLS, X25519MLKEM768), and upgrade it if it "
                 "has none.",
                 "Test against every peer that must keep working; keep the classical group only for those that cannot "
                 "move yet."])
    if role == "sig":
        return (f"Plan to replace {name} signatures in this code with ML-DSA (FIPS 204) before the 2030 deprecation "
                f"(NIST IR 8547). Nothing recorded today is exposed by this; the risk is forged signatures later.",
                [_FIND, _AGILE, "Check your crypto library's documentation for ML-DSA, and upgrade it if it has none.",
                 "During the change, verify old and new signatures; sign only with the new one once every verifier "
                 "accepts it."])
    return (f"Find what this {name} key does: where it establishes keys, move to a hybrid ML-KEM key exchange (FIPS "
            f"203); where it signs, plan ML-DSA (FIPS 204), both before the 2030 deprecation (NIST IR 8547).",
            [_FIND, "For each use, note whether the key establishes keys or signs.", _AGILE,
             "Check your crypto library's documentation for ML-KEM and ML-DSA, and upgrade it if it has none."])


def _sqlserver(qs, name, facts):
    """A key held inside SQL Server: fixed with T-SQL, not in a TLS cipher list."""
    line = facts.get("line", "")
    again = "Discover this asset again to confirm."
    if qs == "WEAK":
        if line.startswith("database master key"):
            return (f"Regenerate the database master key: it is protected with {name}, and SQL Server has deprecated "
                    f"every symmetric algorithm but AES since SQL Server 2016.",
                    ["Run `ALTER MASTER KEY REGENERATE WITH ENCRYPTION BY PASSWORD = '<new password>'`; it re-protects "
                     "the keys below it.", "Back up the regenerated key.", again])
        if line.startswith("TDE database encryption key"):
            return (f"Regenerate this database's TDE key with AES_256: {name} is deprecated since SQL Server 2016.",
                    ["Run `ALTER DATABASE ENCRYPTION KEY REGENERATE WITH ALGORITHM = AES_256` in the database.", again])
        return (f"Re-create this key with AES_256 and re-encrypt what it protects: SQL Server has deprecated every "
                f"symmetric algorithm but AES since SQL Server 2016, and a key's algorithm cannot be changed in place.",
                ["Create the new key: `CREATE SYMMETRIC KEY <name> WITH ALGORITHM = AES_256 ENCRYPTION BY ...`.",
                 "Decrypt the columns with the old key and encrypt them again with the new one.",
                 "Drop the old key.", again])
    if facts.get("bits") and facts["bits"] < 2048:
        return (f"Replace this {name} key now with RSA 2048 or larger: below 2048 bits it is breakable today, before "
                f"any quantum computer.",
                ["Create the new key, and re-protect or re-sign what the old key covered.", "Drop the old key.", again])
    return (f"Record this {name} key and plan its replacement: anyone holding a copy of the database or a backup could "
            f"use a large enough quantum computer to recover what it protects. Checked on SQL Server 2022: its "
            f"asymmetric keys are RSA only, so ask Microsoft for its post-quantum plan.",
            ["Record the key, what it protects and its owner in the cryptographic inventory.",
             "Limit who can reach backups and the master database: they hold what this key protects.",
             "Ask Microsoft for its post-quantum plan for TDE, Always Encrypted and certificates, and put the migration "
             "in the PQC roadmap (quantum-vulnerable algorithms are deprecated after 2030, NIST IR 8547)."])


def advise(rule: str, role: str, quantum_status: str, name: str, platform: str = "", facts: dict = None):
    """(recommendation, developer_steps) for one finding. `facts`: bits (key or
    group size), tls13 (True/False/None), ca, codesign, gap ("tls13-off" or
    "not-evidenced"), line (the evidence line)."""
    facts = facts or {}
    qs = (quantum_status or "").upper()
    name = re.sub(r"\s*\((?:key size not shown|unspecified key size|classical fallback)\)", "",
                  name or "").strip() or name
    if qs == "SAFE":
        return ("No action needed for this algorithm; keep it in the cryptographic inventory.",
                "1. Keep it configured; prefer AES-256 and SHA-384 or stronger where there is a choice. "
                "2. Re-run the scan after configuration changes.")
    if platform in ("source-code", "mssql") and _CERT_DUMP_LINE.search(facts.get("line", "")):
        platform = "cert"                       # a certificate is a certificate wherever it was found
    if platform == "source-code":
        rec, steps = _source_code(role, qs, name, facts)
    elif platform == "mssql":
        rec, steps = _sqlserver(qs, name, facts)
    elif facts.get("gap"):
        rec, steps = _gap(facts["gap"], platform, name, facts)
    elif facts.get("bits") and facts["bits"] < 2048:
        rec, steps = _short(platform, name, facts)
    elif qs == "WEAK":
        rec, steps = _weak(rule, role, platform, name, facts)
    elif role == "fallback":
        rec, steps = (f"No change needed now: {name} is offered only after the hybrid post-quantum group, for "
                      f"clients that cannot negotiate it yet. Remove it once those clients are upgraded.",
                      ["Keep the hybrid group first in the list.",
                       "Track which clients still fall back, and remove the classical group when none do."])
    elif role == "sig":
        rec, steps = _sig(platform, name, facts)
    elif role == "kex" or rule == "rsa-kx":
        rec, steps = _kex(platform, name, facts)
        if rule in ("dhe", "ecdhe") and platform not in ("openssh", "strongswan"):
            rec = (f"TLS 1.2's {name.split(' (')[0]} suites cannot carry a post-quantum key exchange: serve TLS 1.3 "
                   f"with the hybrid group X25519MLKEM768 (ML-KEM, FIPS 203) first, and phase the "
                   f"{name.split(' (')[0]} suites out as clients move to TLS 1.3.")
            steps = steps + [f"Remove the {name.split(' (')[0]}-* suites from the TLS 1.2 cipher list once clients "
                             f"use TLS 1.3."]
        if rule == "rsa-kx":
            rec = ("Disable static RSA key exchange (TLS_RSA_* suites): it has no forward secrecy, so one "
                   "private key decrypts every recorded session. Allow (EC)DHE and, for TLS 1.3, the hybrid "
                   "ML-KEM group (FIPS 203).")
            steps = [_CIPHER_STEPS.get(platform, "Remove the TLS_RSA_* suites (names without ECDHE/DHE) from "
                                                  "the cipher list.")] + steps
    else:  # pk: the evidence does not show what the key does
        rec_k, steps_k = _kex(platform, name, facts)
        rec = (f"Find what {name} does here: where it establishes keys, add a hybrid ML-KEM key exchange (FIPS "
               f"203); where it signs, plan ML-DSA (FIPS 204) before the 2030 deprecation (NIST IR 8547).")
        steps = ["Identify each use of this key (TLS certificate, key transport, SSH, signing).",
                 "Key establishment: " + steps_k[-2 if len(steps_k) > 1 else 0],
                 "Signatures: plan ML-DSA certificates or keys when the CA and clients support them."]
    return rec, " ".join(f"{i}. {s}" for i, s in enumerate(steps, 1))
