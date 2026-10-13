# -*- coding: utf-8 -*-
"""An app patch starts the code it carries, not the code it was laid on.

A patch is built on the app image the customer already runs
(release/docker/Dockerfile.app.rebase). That image's start command named
src.api.main, which became src.backend.main in the 2026-10-13 restructure:
inherited, it started the base image's old code, or nothing. So the rebase
restates Dockerfile.app's start command, and removes the base image's /app/src
first so a moved module is not left behind beside its new copy.
"""
import os

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DOCKER = os.path.join(ROOT, "release", "docker")


def _read(name):
    with open(os.path.join(DOCKER, name), encoding="utf-8") as f:
        return f.read()


def _cmd(name):
    text = _read(name)
    return text[text.index('CMD ["sh", "-c", "'):].strip()


def test_a_patch_starts_what_a_full_image_starts():
    assert _cmd("Dockerfile.app.rebase") == _cmd("Dockerfile.app")
    assert "uvicorn src.backend.main:app" in _cmd("Dockerfile.app")


def test_a_patch_drops_the_base_images_code_before_copying_its_own():
    text = _read("Dockerfile.app.rebase")
    assert text.index("RUN rm -rf /app/src") < text.index("COPY --chown=appuser:appuser src/ /app/src/")


def test_the_module_it_starts_is_there():
    assert os.path.isfile(os.path.join(ROOT, "src", "backend", "main.py"))
