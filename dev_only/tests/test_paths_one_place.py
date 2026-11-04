# -*- coding: utf-8 -*-
"""Every folder the app reads its data from is named in one place.

That place is src/backend/shared/paths.py. Modules used to walk up from their
own file ("../../data/assets"), and the 2026-10-13 restructure moved most of
them. A walk that ends in the wrong folder fails silently: the knowledge
loaders catch the missing file and carry on with empty data.
"""
import ast
import os

from src.backend.shared import paths

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


def test_the_named_folders_are_this_repositorys():
    assert os.path.normcase(paths.ROOT_DIR) == os.path.normcase(ROOT)
    for d in (paths.FRONTEND_DIR, paths.KNOWLEDGE_DIR, paths.LOGO_DIR, paths.ASSETS_DIR):
        assert os.path.isdir(d), d


def test_the_page_the_logo_and_the_knowledge_are_where_they_are_named():
    assert os.path.isfile(os.path.join(paths.FRONTEND_DIR, "index.html"))
    assert os.path.isfile(os.path.join(paths.FRONTEND_DIR, "app.js"))
    assert os.path.isfile(os.path.join(paths.LOGO_DIR, "shield_logo.png"))
    for name in ("cisa_kev.json", "cwe_mitigations.json", "pqc_oem_readiness.json", "pqc_x509_oids.json",
                 "iana_tls_ciphersuites.json", "liboqs_algorithms.json", "cwe_nist_mappings.json",
                 "nist_knowledge.json", "iso27001_knowledge.json", "pqc_knowledge.json", "owasp_top10_2025.json"):
        assert os.path.isfile(os.path.join(paths.KNOWLEDGE_DIR, name)), name


def test_no_module_walks_up_from_its_own_file():
    # paths.py itself, and retrieval's embedding cache, which sits beside its module.
    allowed = {"src/backend/shared/paths.py", "src/backend/iso/search.py"}
    walkers = []
    for root, _dirs, files in os.walk(os.path.join(ROOT, "src")):
        for fn in files:
            if not fn.endswith(".py"):
                continue
            p = os.path.relpath(os.path.join(root, fn), ROOT).replace("\\", "/")
            with open(os.path.join(root, fn), encoding="utf-8") as f:
                tree = ast.parse(f.read())
            if p not in allowed and any(isinstance(n, ast.Name) and n.id == "__file__" for n in ast.walk(tree)):
                walkers.append(p)
    assert not walkers, walkers
