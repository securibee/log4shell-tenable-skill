"""Owner resolution: an owner CSV first, then a Tenable tag, else unassigned.

Moved from the PHP2Shell skill's plan.py (Owners, load_owners, owner_for) and
render.py (remembered_owners); component-neutral, so owner_for takes the asset
key and asset dict rather than a verification result.
"""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Optional

from .model import s

_ID_COLUMNS = ("asset_id", "hostname", "fqdn", "ip")


def _norm(value) -> str:
    return s(value).lower()


class Owners:
    """Owner file lookups: asset_id, then hostname, FQDN and IP; first non-blank owner wins."""

    def __init__(self, by_column: Optional[dict] = None, duplicates: int = 0):
        self._by = by_column or {}
        self.duplicates = duplicates

    def match(self, asset: dict, key: str) -> Optional[str]:
        wanted = [("asset_id", [key]), ("hostname", [asset.get("name")]),
                  ("fqdn", asset.get("fqdns") or []), ("ip", asset.get("ips") or [])]
        for column, values in wanted:
            table = self._by.get(column, {})
            for v in values:
                if _norm(v) and _norm(v) in table:
                    return table[_norm(v)]
        return None


def load_owners(path: Optional[Path]) -> Owners:
    """Read an owner CSV; Excel quirks are handled (BOM, header case, repeated rows)."""
    if path is None:
        return Owners()
    try:
        return _read_owners(path)
    except UnicodeDecodeError:
        raise ValueError("owner file is not UTF-8; save it as CSV UTF-8 (%s)" % path) from None


def _read_owners(path: Path) -> Owners:
    with open(path, newline="", encoding="utf-8-sig") as f:
        reader = csv.reader(f)
        header = [h.strip().lower() for h in next(reader, [])]
        if "owner" not in header:
            raise ValueError("owner file %s has no 'owner' column (headers: %s)"
                             % (path, ", ".join(header) or "none"))
        columns = [c for c in _ID_COLUMNS if c in header]
        if not columns:
            raise ValueError("owner file %s needs at least one of: %s"
                             % (path, ", ".join(_ID_COLUMNS)))
        at = {c: header.index(c) for c in columns}
        tables: dict = {c: {} for c in columns}
        duplicates = 0
        for row in reader:
            def cell(i):
                return s(row[i]) if i < len(row) else ""
            owner = cell(header.index("owner"))
            if not owner:
                continue
            ids = {c: _norm(cell(i)) for c, i in at.items()}
            if any(v and v in tables[c] for c, v in ids.items()):
                duplicates += 1
            for c, v in ids.items():
                if v:
                    tables[c].setdefault(v, owner)
    return Owners(tables, duplicates)


def owner_for(key: str, asset: dict, owners: Owners) -> tuple:
    """(owner, owner_source): the owner file, then a Tenable tag, else unassigned."""
    hit = owners.match(asset, key)
    if hit:
        return hit, "owner-file"
    tag = asset.get("owner_tag")
    if isinstance(tag, dict) and s(tag.get("value")):
        category = s(tag.get("category")) or "Owner"
        return s(tag.get("value")), "tag:" + category
    return "", "unassigned"


def remembered_owners(run_dir) -> Optional[str]:
    """The owner file the skill saved in config.json beside the run folders, or None.

    A remembered file that is gone, or a config.json that cannot be read, is an error:
    rendering on without it would silently drop every owner-file assignment.
    """
    config = Path(run_dir).resolve().parent / "config.json"
    try:
        path = json.loads(config.read_text(encoding="utf-8")).get("owner_file")
    except FileNotFoundError:
        return None
    except (OSError, ValueError, AttributeError) as exc:
        raise ValueError("cannot read %s (%s); fix it or pass --owners" % (config, exc)) from None
    if not path:
        return None
    if not Path(path).expanduser().is_file():
        raise ValueError("owner file %s saved in %s not found; pass --owners with its new path"
                         % (path, config))
    return str(Path(path).expanduser())
