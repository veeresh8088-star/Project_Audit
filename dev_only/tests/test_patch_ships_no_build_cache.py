# -*- coding: utf-8 -*-
"""A code patch does not carry the build machine's embedding cache.

src/backend/iso/.embeddings_cache.pkl holds the embeddings of the documents
scanned on the machine that builds the release -- their file names included,
some of them client documents. The app image has always left it out
(Dockerfile.app.dockerignore, and image_smoke_test.py checks). A --patch
bundle copied src/ whole and shipped it to the customer.
"""
import importlib.util
import os
import sys
import tarfile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def _bundler():
    spec = importlib.util.spec_from_file_location(
        "bundler_under_test", os.path.join(ROOT, "release", "bundle", "build_customer_bundle.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _repo(tmp_path):
    repo = tmp_path / "repo"
    iso = repo / "src" / "backend" / "iso"
    iso.mkdir(parents=True)
    (iso / "search.py").write_text("x = 1\n")
    (iso / ".embeddings_cache.pkl").write_bytes(b"embeddings of Client_Policy.docx")
    (repo / "config").mkdir()
    (repo / "config" / "retrieval_config.json").write_text("{}")
    (repo / "release" / "docker").mkdir(parents=True)
    (repo / "release" / "docker" / "Dockerfile.app.rebase").write_text("FROM base\n")
    (repo / "release" / "customer").mkdir(parents=True)
    for name in ("apply_patch.sh", "apply_patch.bat"):
        (repo / "release" / "customer" / name).write_text("from __FROM__ to __TO__\n")
    (repo / "docker-compose.yml").write_text("services:\n  app:\n    image: aicyberauditbox-app:1.0\n")
    return repo


def test_a_patch_leaves_the_embedding_cache_behind(tmp_path, monkeypatch):
    bundler = _bundler()
    repo = _repo(tmp_path)
    monkeypatch.setattr(bundler, "PROJECT", str(repo))
    monkeypatch.setattr(bundler, "missing_requirements", lambda base: [])
    monkeypatch.setattr(sys, "argv", ["build_customer_bundle.py", "--version", "1.1", "--skip-build",
                                      "--patch", "1.0", "--out", str(tmp_path / "out")])
    assert bundler.main() == 0
    with tarfile.open(str(tmp_path / "out" / "v1.1" / "AICyberAuditBox-1.1-patch.tar.gz")) as t:
        names = t.getnames()
    assert any(n.endswith("src/backend/iso/search.py") for n in names), names   # the code still ships
    assert not any(n.endswith(".embeddings_cache.pkl") for n in names), names
