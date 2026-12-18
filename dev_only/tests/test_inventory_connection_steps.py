"""Test connection says where it failed and what to correct (server name, network and port, TLS,
sign-in, repository / database, read permission). Driver messages are the ones seen live on
PostgreSQL 16 and SQL Server 2022 (pymssql 2.4.6), 2026-12-18."""
import socket

import pytest

from src.backend.inventory.collectors import base, github, mssql, postgres
from src.backend.inventory.collectors.base import CollectorError, failure


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def test_failure_marks_steps_before_at_and_after():
    f = failure(CollectorError("no", "login", "fix it"))
    states = {s["key"]: s["state"] for s in f["steps"]}
    assert states == {"address": "ok", "network": "ok", "tls": "ok", "login": "fail", "target": "skip",
                      "access": "skip"}
    assert f["ok"] is False and f["fix"] == "fix it" and f["message"] == "no"
    assert "steps" not in failure(CollectorError("plain"))          # no step: the message alone


def test_reach_tells_a_wrong_name_from_a_closed_port():
    with pytest.raises(CollectorError) as e:
        base.reach("db.nohost.invalid", 5432, "PostgreSQL", 5432)
    assert e.value.step == "address" and "not found" in str(e.value)
    with pytest.raises(CollectorError) as e:
        base.reach("127.0.0.1", _free_port(), "SQL Server", 1433)
    assert e.value.step == "network" and "refused" in str(e.value) and "1433" in e.value.fix


@pytest.mark.parametrize("raw, step", [
    ('FATAL:  password authentication failed for user "x"', "login"),
    ('FATAL:  no pg_hba.conf entry for host "10.0.0.9", user "x", database "y", SSL encryption', "login"),
    ('FATAL:  database "nodb" does not exist', "target"),
    ("permission denied for table pg_hba_file_rules", "access"),
    ("server closed the connection unexpectedly", "network"),
])
def test_postgres_driver_errors_by_step(raw, step):
    err = postgres._classify(Exception(raw), {"host": "h", "port": 5432, "username": "x", "database": "nodb"})
    assert err.step == step and err.fix


@pytest.mark.parametrize("raw, step", [
    (b"Login failed for user 'sa'.DB-Lib error message 20018, severity 14:\nGeneral SQL Server error", "login"),
    (b"DB-Lib error message 20018, severity 14:\nGeneral SQL Server error: Check messages from the SQL Server", "login"),
    (b"DB-Lib error message 20017, severity 9:\nUnexpected EOF from the server (127.0.0.1)", "network"),
    (b"Cannot open database \"x\" requested by the login. (4060)", "target"),
])
def test_mssql_driver_errors_by_step(raw, step):
    # pymssql tags every failure 18456: the number alone would call each of these a wrong password
    err = mssql._classify(Exception(18456, raw), {"host": "h", "port": 1433, "database": "x", "username": "u"})
    assert err.step == step and err.fix


def test_mssql_wrong_database_is_told_from_a_wrong_password(monkeypatch):
    calls = []

    class _Conn:
        def close(self):
            pass

    def fake_open(pymssql, asset, password, database, timeout):
        calls.append(database)
        if database != "master":
            raise Exception(18456, b"Login failed for user 'u'. DB-Lib error message 20018")
        return _Conn()

    monkeypatch.setattr(mssql, "reach", lambda *a, **k: None)
    monkeypatch.setattr(mssql, "_open", fake_open)
    with pytest.raises(CollectorError) as e:
        mssql._connect({"host": "h", "port": 1433, "database": "bankdb", "username": "u"}, "pw")
    assert calls == ["bankdb", "master"] and e.value.step == "target" and "bankdb" in str(e.value)


class _Resp:
    def __init__(self, code, headers=None):
        self.status_code, self.headers = code, headers or {}


@pytest.mark.parametrize("code, headers, what, step", [
    (401, {}, "the repository", "login"),
    (403, {"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "0"}, "the repository", "access"),
    (403, {"X-GitHub-SSO": "required; url=x"}, "the repository", "access"),
    (403, {}, "the repository", "access"),
    (429, {}, "branch 'main'", "access"),
    (404, {}, "the repository", "target"),
    (404, {}, "branch 'mian'", "target"),
])
def test_github_answers_by_step(code, headers, what, step):
    class _S:
        def get(self, url, timeout, **kw):
            return _Resp(code, headers)
    with pytest.raises(CollectorError) as e:
        github._get(_S(), "https://api.github.com/repos/o/r", what)
    assert e.value.step == step and e.value.fix


def test_github_unknown_host_is_the_address_step():
    import requests

    class _S:
        def get(self, url, timeout, **kw):
            raise requests.exceptions.ConnectionError("Failed to resolve 'gihtub.example' ([Errno 11001] getaddrinfo failed)")
    with pytest.raises(CollectorError) as e:
        github._get(_S(), "https://gihtub.example/api/v3/repos/o/r", "the repository")
    assert e.value.step == "address"


def test_the_api_returns_steps(monkeypatch):
    from src.backend.api import inventory as api
    ok = api._test_one.__wrapped__ if hasattr(api._test_one, "__wrapped__") else api._test_one

    class _C:
        @staticmethod
        def test_connection(asset, secret):
            raise CollectorError("Nothing is listening on h:1: the connection was refused.", "network", "Check the port.")
    monkeypatch.setattr(api, "for_source", lambda code: _C)
    out = ok("postgresql", {}, "")
    assert out["ok"] is False and out["step"] == "network" and "Fix: Check the port." in out["message"]
