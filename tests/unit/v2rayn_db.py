"""Build v2rayN databases for tests: a schema-only layout from tests/fixtures/v2rayn/ filled
with made-up rows. Used by the unit tests and the container test."""
import os
import sqlite3

FIXTURES = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "fixtures", "v2rayn")


def build(path, profiles, subs=(), order=None, layout="layout-2026.sql"):
    """Write a database at `path`. `profiles` and `subs` are lists of {column: value}; columns
    a layout does not have are left out. `order` lists IndexIds in v2rayN's display order."""
    if os.path.exists(path):
        os.unlink(path)
    with open(os.path.join(FIXTURES, layout)) as f:
        schema = f.read()
    db = sqlite3.connect(path)
    db.executescript(schema)

    def insert(table, row):
        cols = {r[1] for r in db.execute(f'PRAGMA table_info("{table}")')}
        row = {k: v for k, v in row.items() if k in cols}
        names = ", ".join(f'"{k}"' for k in row)
        db.execute(f'INSERT INTO "{table}" ({names}) VALUES ({", ".join("?" * len(row))})',
                   list(row.values()))

    for p in profiles:
        insert("ProfileItem", p)
    for s in subs:
        insert("SubItem", s)
    for i, idx in enumerate(order or []):
        insert("ProfileExItem", {"IndexId": idx, "Sort": i, "Delay": 100 + i})
    db.commit()
    db.close()
    return path


def profile(idx, ctype, remarks, address, port, key="", **cols):
    row = {"IndexId": idx, "ConfigType": ctype, "ConfigVersion": 3, "Remarks": remarks,
           "Address": address, "Port": port, "Id": key, "Subid": "", "IsSub": 0}
    row.update(cols)
    return row
