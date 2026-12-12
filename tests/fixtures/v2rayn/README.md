# v2rayN database fixtures

Schema only: the `CREATE TABLE` statements of the three tables proxyctl reads. Tests build a
database from a layout and fill it with made-up rows (`tests/unit/v2rayn_db.py`); no row of a
real database is ever kept here.

- `layout-2026.sql`: the layout of a current v2rayN (late 2026), with the JSON columns
  `ProtoExtra` and `TransportExtra` and the `Username`/`Password` columns.
- `layout-classic.sql`: the older columns only (reconstructed by leaving the newer ones out).
