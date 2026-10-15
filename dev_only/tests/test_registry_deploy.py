# -*- coding: utf-8 -*-
"""The Artifact Registry deployment (docker-compose.registry.yml, setup_registry.sh,
update.sh, release.sh) is the offline stack with registry images -- nothing else.

    pytest dev_only/tests/test_registry_deploy.py -v

Written for a customer install from the registry. The guide it replaces pulled registry images but
started docker-compose.customer.yml, which names local images, so
`up --no-build` found none; and it relied on ufw to keep the database and Redis
ports closed, which Docker's own firewall rules bypass.

Since then a release is its app image: its labels name the LLM and database
versions that go with it, and the compose file and update.sh travel inside it
(/deploy). release.sh publishes one; setup_registry.sh and update.sh install
it and write the three versions into .env, so nobody edits them. These tests
pin the shape; the scripts themselves are run end to end, against a registry
and a Docker daemon, by dev_only/qa/registry_e2e/run_e2e.sh.
"""
import os

import yaml

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
LABELS = ("org.opencontainers.image.version", "com.dhiware.aicyberauditbox.llm-version",
          "com.dhiware.aicyberauditbox.db-version")


def _load(name):
    with open(os.path.join(ROOT, name), encoding="utf-8") as fh:
        return yaml.safe_load(fh)


def _raw(name):
    with open(os.path.join(ROOT, name), "rb") as fh:
        return fh.read()


REG = _load("release/customer/docker-compose.registry.yml")
OFF = _load("release/customer/docker-compose.customer.yml")


def test_the_registry_stack_is_the_offline_stack():
    assert set(REG["services"]) == set(OFF["services"])
    for name, off in OFF["services"].items():
        reg = REG["services"][name]
        for key in ("container_name", "command", "network_mode", "depends_on", "volumes",
                    "healthcheck", "restart"):
            assert reg.get(key) == off.get(key), (name, key)
        assert sorted(reg.get("environment") or []) == sorted(off.get("environment") or []), name
    assert REG["volumes"] == OFF["volumes"]


def test_the_images_come_from_the_registry_with_versions_from_env():
    # One version per component, so a component that did not change keeps its
    # image line exactly, and compose leaves its container running.
    want = {"shakthidb": "DB_VERSION", "llm": "LLM_VERSION", "llm-embed": "LLM_VERSION", "app": "APP_VERSION"}
    for name, svc in REG["services"].items():
        if name == "redis":
            assert svc["image"] == OFF["services"]["redis"]["image"]
            continue
        assert svc["image"].startswith("${AICB_REGISTRY:-asia-south1-docker.pkg.dev/"), svc["image"]
        assert "${" + want[name] + ":-" in svc["image"], svc["image"]


def test_only_port_8000_is_open_to_the_network():
    for name, svc in REG["services"].items():
        for p in svc.get("ports") or []:
            assert p == "8000:8000" or str(p).startswith("127.0.0.1:"), (name, p)
    assert not REG["services"]["redis"].get("ports"), "Redis has no password; it must not be published"


def _script(name):
    raw = _raw(name)
    assert b"\r" not in raw, "CRLF line endings break the script on Linux"
    assert raw.startswith(b"#!/bin/sh\n")
    return raw.decode("utf-8")


def test_the_setup_script_installs_a_release_and_protects_the_database_password():
    text = _script("release/customer/setup_registry.sh")
    assert "--password-stdin" in text and "_json_key" in text      # the key is never on a command line
    # A new password is never written over this folder's existing database --
    # and only this folder's: another installation's volume on the same machine
    # is not a reason to refuse.
    assert 'grep -qx "${PROJECT}_pgdata"' in text
    assert '"$REGISTRY/app:stable"' in text                         # the newest release, unless one is named
    assert 'docker cp "$CID:/deploy/."' in text                     # its compose file, from its own image
    for label in LABELS:
        assert label in text
    for line in ('say "APP_VERSION=$VERSION"', 'say "LLM_VERSION=$LLM_V"', 'say "DB_VERSION=$DB_V"'):
        assert line in text
    assert "docker-compose.registry.yml" in text


def test_update_refuses_while_an_audit_runs_and_backs_up_before_changing_anything():
    text = _script("release/customer/update.sh")
    check = text.index("/api/system/running-audits")
    pull = text.index("new_compose pull")
    backup = text.index("pg_dumpall -U postgres -p 15234")
    write = text.index('cp "$WORK/$COMPOSE" "$COMPOSE"')
    restart = text.index('docker compose -f "$COMPOSE" up -d --remove-orphans')
    assert check < pull < backup < write < restart
    assert 'grep -q "shakthidb_master"' in text                     # a backup that would restore nothing stops it
    assert "audit(s) running" in text


def test_update_rewrites_only_the_versions_in_env():
    text = _script("release/customer/update.sh")
    kept = text.split("grep -v -E '", 1)[1].split("'", 1)[0]
    assert kept.startswith("^(APP_VERSION|LLM_VERSION|DB_VERSION)=")
    assert "POSTGRES_PASSWORD" not in kept and "AICB_REGISTRY" not in kept
    assert '"APP_VERSION=$TARGET" "LLM_VERSION=$LLM_T" "DB_VERSION=$DB_T"' in text


def test_update_puts_the_previous_release_back_when_the_new_one_does_not_start():
    text = _script("release/customer/update.sh")
    assert 'wait_for "$TARGET"' in text
    rollback = text.split('wait_for "$TARGET"', 1)[1]
    assert 'cp "$BACKUP/.env" .env && cp "$BACKUP/$COMPOSE" "$COMPOSE"' in rollback
    assert 'wait_for "$CURRENT"' in rollback


def test_the_app_image_carries_the_installation_files():
    files = ("release/customer/docker-compose.registry.yml release/customer/update.sh "
             "release/customer/setup_registry.sh /deploy/")
    for dockerfile in ("release/docker/Dockerfile.app", "release/docker/Dockerfile.app.rebase"):
        assert ("COPY " + files) in _raw(dockerfile).decode("utf-8"), dockerfile


def test_release_never_replaces_a_published_number_and_offers_it_last():
    text = _script("release/bundle/release.sh")
    assert 'exists "$REGISTRY/app:$VERSION"' in text and "is already published" in text
    assert 'refs/tags/v$VERSION' in text                            # built from a tagged commit
    assert "image_smoke_test.py" in text
    for label in LABELS:
        assert label in text
    assert text.index('docker push -q "$APP"') < text.index('"$REGISTRY/app:stable" >/dev/null \\')
