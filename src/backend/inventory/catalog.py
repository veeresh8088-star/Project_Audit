"""Asset categories and the sources linked to them.

Both are database rows (inventory_categories, inventory_sources), each source
pointing at its category, so the Add asset form offers exactly what the rows
say. A source with enabled=False is listed as coming later; turning one on is
an UPDATE plus a collector, never a change to the form.
"""
from typing import Dict, List, Optional

# code, label, what a CBOM records for it, order
CATEGORIES = [
    ("source_code", "Source Code", "Algorithms and keys used by the code", 1),
    ("database", "Database", "Protocols, certificates and keys of the server", 2),
]

# category, code, label, enabled, default port, order
SOURCES = [
    ("source_code", "github", "GitHub", True, None, 1),
    ("source_code", "bitbucket", "Bitbucket", False, None, 2),
    ("source_code", "git", "Git", False, None, 3),
    ("source_code", "svn", "SVN", False, None, 4),
    ("database", "postgresql", "PostgreSQL", True, 5432, 1),
    ("database", "mssql", "Microsoft SQL Server", True, 1433, 2),
]


def ensure_catalog(db) -> None:
    """Adds any missing category or source row. Existing rows are left as they
    are, so a source an installation turned on or off stays that way."""
    from src.database.db import InventoryCategory, InventorySource
    changed = False
    cats: Dict[str, InventoryCategory] = {c.code: c for c in db.query(InventoryCategory).all()}
    for code, label, cbom_field, order in CATEGORIES:
        if code not in cats:
            row = InventoryCategory(code=code, label=label, cbom_field=cbom_field, sort_order=order)
            db.add(row)
            cats[code] = row
            changed = True
    if changed:
        db.flush()
    have = {s.code for s in db.query(InventorySource).all()}
    for cat_code, code, label, enabled, port, order in SOURCES:
        if code not in have:
            db.add(InventorySource(category_id=cats[cat_code].id, code=code, label=label,
                                   enabled=enabled, default_port=port, sort_order=order))
            changed = True
    if changed:
        db.commit()


def catalog(db) -> List[dict]:
    """Categories, each with its sources, in display order."""
    from src.database.db import InventoryCategory, InventorySource
    ensure_catalog(db)
    out = []
    for c in db.query(InventoryCategory).order_by(InventoryCategory.sort_order).all():
        srcs = (db.query(InventorySource).filter(InventorySource.category_id == c.id)
                .order_by(InventorySource.sort_order).all())
        out.append({
            "code": c.code, "label": c.label, "cbom_field": c.cbom_field,
            "sources": [{"code": s.code, "label": s.label, "enabled": bool(s.enabled),
                         "default_port": s.default_port} for s in srcs],
        })
    return out


def source_row(db, code: str):
    from src.database.db import InventorySource
    ensure_catalog(db)
    return db.query(InventorySource).filter(InventorySource.code == (code or "").strip().lower()).first()


def category_of(db, source) -> Optional[object]:
    from src.database.db import InventoryCategory
    return db.query(InventoryCategory).filter(InventoryCategory.id == source.category_id).first()
