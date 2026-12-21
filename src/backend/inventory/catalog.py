"""Asset categories and the sources linked to them.

Both are database rows (inventory_categories, inventory_sources), each source
pointing at its category. What each source is located by and what login it
needs lives in inventory/asset_types.py, which also lists them; every source
can be added (the owner, 2026-12-16: "i must be able to add any asset"). Only
some have a reader that discovers them (collectors.for_source).
"""
from typing import Dict, List, Optional

from src.backend.inventory import asset_types

CATEGORIES = asset_types.CATEGORIES

# category, code, label, enabled, default port, order
SOURCES = []
_order: Dict[str, int] = {}
for _cat, _code, _label, _port, _login, _fields, _need in asset_types.TYPES:
    _order[_cat] = _order.get(_cat, 0) + 1
    SOURCES.append((_cat, _code, _label, True, _port, _order[_cat]))

# Listed as "later" before any type could be added: turned on once, here.
_WERE_LATER = ("bitbucket", "git", "svn")


def ensure_catalog(db) -> None:
    """Adds any missing category or source row. Existing rows keep their labels;
    categories and sources follow the list's order, and the three once listed as
    "later" are turned on."""
    from src.database.db import InventoryCategory, InventorySource
    changed = False
    cats: Dict[str, InventoryCategory] = {c.code: c for c in db.query(InventoryCategory).all()}
    for code, label, cbom_field, order in CATEGORIES:
        if code not in cats:
            row = InventoryCategory(code=code, label=label, cbom_field=cbom_field, sort_order=order)
            db.add(row)
            cats[code] = row
            changed = True
        elif cats[code].sort_order != order:
            cats[code].sort_order = order               # "Other" stays last as categories are added
            changed = True
    if changed:
        db.flush()
    rows = {s.code: s for s in db.query(InventorySource).all()}
    for code in _WERE_LATER:
        if code in rows and not rows[code].enabled:
            rows[code].enabled = True
            changed = True
    have = set(rows)
    for cat_code, code, label, enabled, port, order in SOURCES:
        if code in rows and rows[code].sort_order != order:
            rows[code].sort_order = order           # the list's order, with the types added since
            changed = True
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
            "sources": [dict({"code": s.code, "label": s.label, "enabled": bool(s.enabled),
                              "default_port": s.default_port}, **asset_types.public_spec(s.code))
                        for s in srcs],
        })
    return out


def source_row(db, code: str):
    from src.database.db import InventorySource
    ensure_catalog(db)
    return db.query(InventorySource).filter(InventorySource.code == (code or "").strip().lower()).first()


def category_of(db, source) -> Optional[object]:
    from src.database.db import InventoryCategory
    return db.query(InventoryCategory).filter(InventoryCategory.id == source.category_id).first()
