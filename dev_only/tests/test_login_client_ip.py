"""Login tries are counted per real client, also behind a gateway (AUDITBOX_TRUSTED_PROXIES), and a client
cannot dodge the limit with its own X-Forwarded-For. Found in the PQC lab (firewall -> nginx -> tool), 2026-12-24."""
import pytest
from starlette.requests import Request

from src.backend.api import login


def _req(peer, xff=None):
    headers = [(b"x-forwarded-for", xff.encode())] if xff is not None else []
    return Request({"type": "http", "method": "POST", "path": "/api/auth/login", "headers": headers,
                    "client": (peer, 5000) if peer else None})


@pytest.fixture(autouse=True)
def _clean(monkeypatch):
    monkeypatch.delenv("AUDITBOX_TRUSTED_PROXIES", raising=False)


def test_unset_keeps_the_old_behaviour_and_ignores_the_header():
    assert login._client_ip(_req("172.30.3.20", "1.2.3.4")) == "172.30.3.20"


def test_no_client_reads_unknown():
    assert login._client_ip(_req(None)) == "unknown"


def test_a_trusted_gateway_passes_the_real_client(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.0/24")
    assert login._client_ip(_req("172.30.3.20", "172.30.1.50")) == "172.30.1.50"


def test_two_users_behind_one_gateway_are_two_buckets(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.20")
    a = login._client_ip(_req("172.30.3.20", "172.30.1.50"))
    b = login._client_ip(_req("172.30.3.20", "172.30.1.1"))
    assert a != b


def test_an_untrusted_peer_cannot_fake_its_address(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.0/24")
    assert login._client_ip(_req("203.0.113.9", "10.9.9.9")) == "203.0.113.9"


def test_a_forged_left_entry_is_skipped(monkeypatch):
    # the attacker writes "X-Forwarded-For: 1.1.1.1"; the gateway appends the real address on the right
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.0/24")
    assert login._client_ip(_req("172.30.3.20", "1.1.1.1, 198.51.100.7")) == "198.51.100.7"


def test_a_chain_of_trusted_proxies_is_walked(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.0/24, 10.0.0.5")
    assert login._client_ip(_req("10.0.0.5", "198.51.100.7, 172.30.3.20")) == "198.51.100.7"


def test_trusted_peer_without_header_is_the_peer(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "172.30.3.0/24")
    assert login._client_ip(_req("172.30.3.20")) == "172.30.3.20"


def test_bad_entries_in_the_setting_are_ignored(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "not-an-ip, ,172.30.3.20")
    assert login._client_ip(_req("172.30.3.20", "garbage, 198.51.100.7")) == "198.51.100.7"


def test_ipv6_works(monkeypatch):
    monkeypatch.setenv("AUDITBOX_TRUSTED_PROXIES", "fd00::/8")
    assert login._client_ip(_req("fd00::20", "2001:db8::7")) == "2001:db8::7"


def test_every_login_route_uses_it():
    import inspect
    src = inspect.getsource(login)
    assert src.count("client_ip = _client_ip(request)") == 4
    assert "client_ip = request.client.host" not in src
