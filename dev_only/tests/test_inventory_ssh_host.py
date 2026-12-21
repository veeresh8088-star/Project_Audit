"""Servers and network devices read over SSH with a read-only login (collectors/ssh_host.py).

An SSH server started in this test answers the reader's fixed commands from a
table, as a Linux server or a Cisco router would. Checked by hand on 2026-12-21
against a real Alpine Linux server (OpenSSH 10.2, nginx with TLS) in Docker.
"""
import os
import socket
import threading

import pytest

paramiko = pytest.importorskip("paramiko")

from src.backend.inventory import records as rec                    # noqa: E402
from src.backend.inventory.collectors import CollectorError, ssh_host  # noqa: E402

FIX = os.path.join(os.path.dirname(__file__), "fixtures")
USER, PW = "auditor", "Lab-Only-Not-A-Secret-1"

SSHD = "KexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\nCiphers aes256-gcm@openssh.com,3des-cbc\n"
NGINX = "server {\n  listen 443 ssl;\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers ECDHE-RSA-AES128-GCM-SHA256:DES-CBC3-SHA;\n}\n"
PRIVATE = "-----BEGIN PRIVATE KEY-----\nMIIEvQIBADANBgkqhkiG9w0BAQEFAASC\n-----END PRIVATE KEY-----\n"


def _pub_pem():
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    k = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return k.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def _linux_answers():
    pub = _pub_pem()

    def answer(cmd):
        if cmd.startswith("uname -sr"):
            return "Linux 6.1.0\nSSHD_READABLE\n"
        if cmd == "uname -s":
            return "Linux\n"
        if cmd.startswith("sshd -T"):
            return None                                   # needs root here
        if cmd.startswith("cat -- /etc/ssh/sshd_config"):
            return SSHD
        if cmd.startswith("cat -- /etc/nginx/http.d/tls.conf"):
            return NGINX
        if cmd.startswith("cat -- /etc/ssl/private/leaked.pem"):
            return PRIVATE                                 # a private key in a readable file
        if cmd.startswith("find "):
            return "/etc/nginx/tls/web.key\n/etc/ssl/private/leaked.pem\n"
        if cmd.startswith("ls /etc/ssh/sshd_config.d"):
            return "/etc/nginx/http.d/tls.conf\n"
        if cmd.startswith("ls /etc/ssh/ssh_host"):
            return ""
        if cmd.startswith("openssl pkey"):
            return pub                                     # the server prints only the public half
        if cmd.startswith("(openssl version"):
            return "OpenSSL 3.0.13 30 Jan 2024\nOpenSSH_9.6p1\n"
        return None
    return answer


def _cisco_answers():
    cfg = open(os.path.join(FIX, "pqc_devices", "cisco_ios.cfg"), encoding="utf-8").read()
    return lambda cmd: {"show running-config": cfg, "terminal length 0": ""}.get(cmd, "% Invalid input detected\n")


class _Server(paramiko.ServerInterface):
    def __init__(self):
        self.cmds = []
        self.ev = threading.Event()

    def check_auth_password(self, u, p):
        return paramiko.AUTH_SUCCESSFUL if (u, p) == (USER, PW) else paramiko.AUTH_FAILED

    def get_allowed_auths(self, u):
        return "password"

    def check_channel_request(self, kind, cid):
        return paramiko.OPEN_SUCCEEDED

    def check_channel_exec_request(self, ch, cmd):
        self.cmds.append(cmd.decode())
        self.ev.set()
        return True


@pytest.fixture
def ssh_server():
    """(port, ran-commands) of an SSH server answering with `answer(cmd)` (None: exit 1, nothing printed)."""
    key = paramiko.RSAKey.generate(2048)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    sock.listen(10)
    state = {"answer": None, "ran": []}

    def handle(c):
        t = paramiko.Transport(c)
        t.add_server_key(key)
        s = _Server()
        try:
            t.start_server(server=s)
        except Exception:
            return
        while t.is_active():
            ch = t.accept(5)
            if ch is None:
                break
            s.ev.wait(5)
            s.ev.clear()
            cmd = s.cmds[-1]
            state["ran"].append(cmd)
            out = state["answer"](cmd)
            if out:
                ch.sendall(out.encode())
            ch.send_exit_status(0 if out is not None else 1)
            ch.close()

    def serve():
        while True:
            try:
                c, _ = sock.accept()
            except OSError:
                return
            threading.Thread(target=handle, args=(c,), daemon=True).start()

    threading.Thread(target=serve, daemon=True).start()
    yield sock.getsockname()[1], state
    sock.close()


def _asset(port, code="linux_server", **details):
    return {"id": 4, "name": "app01", "type": code, "host": "127.0.0.1", "port": port, "username": USER,
            "details": details, "source_label": "Linux / Unix server"}


@pytest.mark.asset_network
def test_a_linux_server_is_read_and_a_private_key_never_leaves_it(ssh_server):
    port, state = ssh_server
    state["answer"] = _linux_answers()
    assert "read access confirmed" in ssh_host.test_connection(_asset(port), PW)
    out = ssh_host.collect(_asset(port), PW, "PQC", lambda p, s: None)
    texts = {d.filename: rec.doc_text(d) for d in out.docs}
    joined = "\n".join(texts.values())
    assert "MIIEvQIBADANBgkqhkiG9w0BAQEFAASC" not in joined and "PRIVATE KEY-----" not in joined
    found = " | ".join(f"{r['status']} {r['what']}" for d in out.docs for r in rec.records_for(d))
    for want in ("WEAK 3DES / Triple DES", "WEAK TLS 1.0", "VULNERABLE Private key (its public half): RSA 2048"):
        assert want in found, found
    assert "Diffie-Hellman group1" in found or "Diffie-Hellman Group 1" in found, found
    assert any("sshd -T needs root" in n for n in out.notes)
    assert out.meta["libraries"][0].startswith("OpenSSL 3.0.13")
    # Only the reader's fixed commands ran.
    assert all(c.split()[0] in ("uname", "sshd", "cat", "ls", "find", "openssl", "(openssl") for c in state["ran"]), state["ran"]


@pytest.mark.asset_network
def test_a_wrong_password_says_it_was_the_sign_in(ssh_server):
    port, state = ssh_server
    state["answer"] = _linux_answers()
    with pytest.raises(CollectorError) as e:
        ssh_host.test_connection(_asset(port), "wrong")
    assert e.value.step == "login" and "rejected" in str(e.value)


@pytest.mark.asset_network
def test_a_cisco_router_is_read_by_its_show_commands(ssh_server):
    port, state = ssh_server
    state["answer"] = _cisco_answers()
    asset = _asset(port, "router", vendor="Cisco")
    assert "read access confirmed" in ssh_host.test_connection(asset, PW)
    out = ssh_host.collect(asset, PW, "PQC", lambda p, s: None)
    found = " | ".join(f"{r['status']} {r['what']}" for d in out.docs for r in rec.records_for(d))
    assert "WEAK IKEv1 (deprecated VPN key exchange protocol)" in found, found
    assert "VULNERABLE Diffie-Hellman Group 2 (1024-bit)" in found, found
    assert "show running-config" in state["ran"]


@pytest.mark.asset_network
def test_a_device_of_unknown_make_says_to_name_its_vendor(ssh_server):
    port, state = ssh_server
    state["answer"] = lambda cmd: None
    with pytest.raises(CollectorError) as e:
        ssh_host.collect(_asset(port, "firewall"), PW, "PQC", lambda p, s: None)
    assert e.value.step == "target" and "vendor" in e.value.fix
