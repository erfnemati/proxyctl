"""v2rayN's database: read it, import its profiles once, or mirror them (sync).

The database (guiConfigs/guiNDB.db under v2rayN's data folder) is read only, from a snapshot
made with SQLite's backup call, so v2rayN can keep writing. Tables used: ProfileItem (the
profiles), SubItem (subscriptions and groups) and ProfileExItem (the order v2rayN shows). The
layout has no version number, so columns are looked up by name: the older ones (Id, Security,
Network, RequestHost, Path, ...) and, when those are empty, the same names inside the newer JSON
columns ProtoExtra and TransportExtra. A missing required column stops with a clear message.

This module is the only place that knows the layout; tests/fixtures/v2rayn/ has schema-only
fixtures (CREATE TABLE statements) for each known layout, filled with made-up rows by the tests.

Import is a one-time copy: profiles become connections; v2rayN subscriptions with a URL become
proxyctl subscriptions (their profiles are added now and replaced by the next `sub update`).
Sync mirrors: the connections of one source are made equal to v2rayN's profiles, keyed by
v2rayN's row id, so renames and edits follow. v2rayN keeps updating its own subscriptions;
proxyctl never fetches those URLs in sync mode. Connections from anywhere else are not touched.
A snapshot that cannot be read, or that would remove every connection, changes nothing.
"""
import contextlib
import hashlib
import json
import os
import pathlib
import sqlite3
import tempfile
from dataclasses import dataclass, field

from proxyctl.model import (
    Connection,
    Endpoint,
    Origin,
    Source,
    Subscription,
    name_ok,
    new_name,
    slug,
    unpinned_lines,
)

KIND = "v2rayn"
DB_REL = ".local/share/v2rayN/guiConfigs/guiNDB.db"
CONFIG_TYPES = {1: "vmess", 2: "custom", 3: "shadowsocks", 4: "socks", 5: "vless", 6: "trojan",
                7: "hysteria2", 8: "tuic", 9: "wireguard", 10: "http", 11: "anytls",
                101: "policy group", 102: "proxy chain"}
RUNNABLE = {1: "vmess", 3: "shadowsocks", 4: "socks", 5: "vless", 6: "trojan", 10: "http"}
CHAIN_TYPES = ("socks", "http")      # usually the inner hop of a chain: only on request
REQUIRED = {"ProfileItem": ("IndexId", "ConfigType", "Address", "Port", "Remarks")}
EXTRA_COLUMNS = ("ProtoExtra", "TransportExtra")


class SourceError(Exception):
    """The database cannot be used, or a sync would do harm. Safe to print (never quotes a
    row)."""


@dataclass
class Profile:
    id: str
    type: int
    remarks: str
    sub_id: str
    sort: int
    cols: dict = field(default_factory=dict)    # column name -> value, extras merged in

    def get(self, key):
        v = self.cols.get(key.lower())
        return "" if v is None else str(v)


@dataclass
class Snapshot:
    profiles: list
    subs: dict          # id -> {"remarks", "url", "user_agent"}
    selected: str | None = None

    def group(self, p):
        return (self.subs.get(p.sub_id) or {}).get("remarks") or ""


# ---------- reading ----------

def _uri(path):
    """SQLite's name for a database that is only read."""
    if os.name == "nt":
        return pathlib.Path(path).absolute().as_uri() + "?mode=ro"
    return f"file:{path}?mode=ro"


def open_snapshot(path=None, data=None):
    """An in-memory copy of the database, from a path (read only) or from bytes (stdin)."""
    tmp = None
    try:
        if data is not None:
            fd, tmp = tempfile.mkstemp(suffix=".db")
            with os.fdopen(fd, "wb") as f:
                f.write(data)
            path = tmp
        if not path or not os.path.isfile(path):
            raise SourceError(f"no v2rayN database at {path}")
        mem = sqlite3.connect(":memory:")
        try:
            with contextlib.closing(sqlite3.connect(_uri(path), uri=True)) as src:
                src.backup(mem)
        except sqlite3.Error:
            mem.close()
            raise SourceError("the v2rayN database cannot be read (is it a v2rayN "
                              "guiNDB.db?)") from None
        return mem
    finally:
        if tmp:
            os.unlink(tmp)


def _columns(db, table):
    try:
        return [r[1] for r in db.execute(f'PRAGMA table_info("{table}")')]
    except sqlite3.Error:
        return []


def read(db, selected=None):
    """A Snapshot of an open database."""
    cols = _columns(db, "ProfileItem")
    if not cols:
        raise SourceError("the database has no ProfileItem table; is it v2rayN's guiNDB.db?")
    lower = {c.lower(): c for c in cols}
    for c in REQUIRED["ProfileItem"]:
        if c.lower() not in lower:
            raise SourceError(f"v2rayN's ProfileItem has no {c} column; this database layout is "
                              "not known yet")
    order = {}
    ex = {c.lower(): c for c in _columns(db, "ProfileExItem")}
    if "indexid" in ex and "sort" in ex:
        for idx, sort in db.execute(f'SELECT "{ex["indexid"]}", "{ex["sort"]}" FROM ProfileExItem'):
            order[idx] = sort or 0
    profiles = []
    cur = db.execute("SELECT * FROM ProfileItem ORDER BY rowid")
    names = [d[0].lower() for d in cur.description]
    for n, row in enumerate(cur):
        d = dict(zip(names, row, strict=False))
        for extra in EXTRA_COLUMNS:
            raw = d.get(extra.lower())
            if not raw:
                continue
            try:
                j = json.loads(raw)
            except (ValueError, TypeError):
                continue
            if isinstance(j, dict):
                for k, v in j.items():
                    if isinstance(v, (str, int, float)) and not d.get(k.lower()):
                        d[k.lower()] = v
        try:
            ctype = int(d.get("configtype") or 0)
        except (TypeError, ValueError):
            ctype = 0
        profiles.append(Profile(str(d.get("indexid") or ""), ctype, str(d.get("remarks") or ""),
                                str(d.get("subid") or ""), order.get(d.get("indexid"), n), d))
    profiles.sort(key=lambda p: p.sort)
    subs = {}
    sc = {c.lower(): c for c in _columns(db, "SubItem")}
    if "id" in sc:
        want = [sc.get(k) for k in ("id", "remarks", "url", "useragent")]
        sel = ", ".join(f'"{c}"' if c else "NULL" for c in want)
        for sid, remarks, url, ua in db.execute(f"SELECT {sel} FROM SubItem"):
            subs[str(sid)] = {"remarks": str(remarks or ""), "url": str(url or ""),
                              "user_agent": str(ua or "") or None}
    return Snapshot(profiles, subs, selected)


def selected_id(db_path):
    """The profile selected in v2rayN (guiNConfig.json next to the database), or None."""
    path = os.path.join(os.path.dirname(db_path), "guiNConfig.json")
    try:
        with open(path, encoding="utf-8-sig") as f:
            j = json.load(f)
    except (OSError, ValueError):
        return None
    v = j.get("IndexId") if isinstance(j, dict) else None
    return str(v) if v else None


# ---------- profile -> endpoint ----------

def endpoint(p):
    """The Endpoint of a profile, or raise SourceError with a countable reason."""
    proto = RUNNABLE.get(p.type)
    if proto is None:
        raise SourceError(f"{CONFIG_TYPES.get(p.type, 'unknown')} profiles are not read")
    address, port = p.get("Address").strip(), p.get("Port")
    try:
        port = int(float(port))
    except ValueError:
        raise SourceError("a profile without a port") from None
    if not address or not 1 <= port <= 65535:
        raise SourceError("a profile without an address or port")
    if proto in ("socks", "http"):
        user = p.get("Username") or p.get("Security")
        secret = p.get("Password") or p.get("Id")
        params = {"user": user} if user else {}
        return Endpoint(proto, address, port, secret, params)
    if proto == "shadowsocks":
        method = p.get("Security")
        if not method or not p.get("Id"):
            raise SourceError("a shadowsocks profile without a method or password")
        return Endpoint(proto, address, port, p.get("Id"), {"method": method})
    if not p.get("Id"):
        raise SourceError(f"a {proto} profile without a key")
    net = (p.get("Network") or "tcp").lower()
    params = {"type": net, "security": p.get("StreamSecurity").lower(), "sni": p.get("Sni"),
              "alpn": p.get("Alpn"), "fp": p.get("Fingerprint"), "pbk": p.get("PublicKey"),
              "sid": p.get("ShortId"), "spx": p.get("SpiderX"), "pqv": p.get("Mldsa65Verify"),
              "flow": p.get("Flow")}
    host, path, header = p.get("RequestHost"), p.get("Path"), p.get("HeaderType")
    if net == "grpc":
        params.update(serviceName=path, mode=header if header in ("gun", "multi") else "",
                      authority=host)
    elif net in ("kcp", "mkcp"):
        params.update(headerType=header if header != "none" else "", seed=path)
    elif net in ("xhttp", "splithttp"):
        params.update(host=host, path=path, mode=header if header != "none" else "",
                      extra=p.get("Extra"))
    else:
        params.update(host=host, path=path)
        if header and header != "none":
            params["headerType"] = header
    if proto == "vless":
        params["encryption"] = p.get("Security") or "none"
    elif proto == "vmess":
        params["scy"] = p.get("Security") or "auto"
    return Endpoint(proto, address, port, p.get("Id"),
                    {k: str(v) for k, v in params.items() if v not in (None, "")})


def wanted(snap, only=None, include_types=(), selected=False):
    """[(profile, endpoint)] to take, and {reason: count} for the rest. `only` is a list of
    group names (v2rayN subscription remarks; "none" for profiles in no group)."""
    out, skipped = [], {}

    def skip(why):
        skipped[why] = skipped.get(why, 0) + 1

    only = {g.lower() for g in only} if only else None
    for p in snap.profiles:
        if selected and p.id != snap.selected:
            continue
        if only is not None and (snap.group(p).lower() or "none") not in only:
            continue
        try:
            e = endpoint(p)
        except SourceError as err:
            skip(str(err))
            continue
        if e.protocol in CHAIN_TYPES and e.protocol not in include_types:
            skip(f"{e.protocol} profiles are skipped (usually a chain's inner hop; "
                 "--include-types to take them)")
            continue
        out.append((p, e))
    return out, skipped


def digest(items):
    """Digest of what matters for the core: ids, remarks, endpoints and order. v2rayN's own
    test results are not in it, so saving them does not restart anything."""
    data = [[p.id, p.remarks, e.to_dict()] for p, e in items]
    return hashlib.sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()[:16]


# ---------- import ----------

def import_once(state, snap, name, supports, db=None, only=None, include_types=(),
                selected=False, replace=False):
    """Copy v2rayN's profiles into the state once. Returns lines to print."""
    if selected and not snap.selected:
        raise SourceError("the profile selected in v2rayN is unknown (guiNConfig.json was not "
                          "found next to the database)")
    items, skipped = wanted(snap, only, include_types, selected)
    lines = []
    if replace:
        mine = [c.name for c in state.from_origin("source", name)]
        lines += unpinned_lines(state.remove(mine))
        if mine:
            lines.append(f"removed {len(mine)} connections of the earlier import")
    taken = set(state.names())
    seen = {c.ident(): c.name for c in state.connections}
    sub_names, added, subs_added = {}, [], []
    for p, e in items:
        sub = snap.subs.get(p.sub_id)
        origin = Origin("source", name, p.id)
        if sub and sub["url"]:
            if p.sub_id not in sub_names:
                existing = [k for k, s in state.subscriptions.items() if s.url == sub["url"]]
                if existing:
                    sub_names[p.sub_id] = existing[0]
                else:
                    base = slug(sub["remarks"]) or "sub"
                    base = base if name_ok(base) else f"sub-{base}"
                    sn, i = base, 2
                    while sn in state.subscriptions:
                        sn, i = f"{base}-{i}", i + 1
                    state.subscriptions[sn] = Subscription(sub["url"], sub["user_agent"])
                    sub_names[p.sub_id] = sn
                    subs_added.append(sn)
            origin = Origin("sub", sub_names[p.sub_id])
        ok, why = supports(e)
        if not ok:
            skipped[why] = skipped.get(why, 0) + 1
            continue
        if e.ident() in seen:
            skipped[f"already there as {seen[e.ident()]}"] = 1 + skipped.get(
                f"already there as {seen[e.ident()]}", 0)
            continue
        n = new_name(p.remarks, e.protocol, taken)
        seen[e.ident()] = n
        state.connections.append(Connection(n, e, remark=p.remarks, origin=origin))
        added.append(n)
    if not added and not subs_added:
        raise SourceError("nothing to import" + (" (" + "; ".join(
            f"{k}: {v}" for k, v in skipped.items()) + ")" if skipped else ""))
    src = state.sources.get(name) or Source(KIND, db, False)
    src.db = db or src.db
    state.sources[name] = src
    lines += [f"skipped {v}: {k}" for k, v in skipped.items()]
    if subs_added:
        lines.append("subscriptions (proxyctl updates them from now on): " + ", ".join(subs_added))
    lines.append(f"imported {len(added)} connections" + (": " + ", ".join(added) if added else ""))
    return lines


# ---------- sync ----------

def sync(state, snap, name, supports, dry_run=False, managed=True):
    """Make the connections of source `name` equal to v2rayN's profiles. Returns
    (changed, lines). Raises SourceError and changes nothing when the snapshot would leave the
    source, or the whole state, without connections."""
    src = state.sources[name]
    opts = src.options or {}
    items, skipped = wanted(snap, opts.get("only"), tuple(opts.get("include_types") or ()))
    usable = []
    for p, e in items:
        ok, why = supports(e)
        if ok:
            usable.append((p, e))
        else:
            skipped[why] = skipped.get(why, 0) + 1
    mine = {c.origin.id: c for c in state.from_origin("source", name)}
    if not usable and mine:
        raise SourceError(f"source {name}: v2rayN has no usable profiles now; nothing changed "
                          f"(it had {len(mine)})")
    others = [c for c in state.connections if c.origin.id not in mine
              or c.origin.kind != "source" or c.origin.ref != name]
    if not usable and not others and managed:
        raise SourceError(f"source {name}: that would leave no connections; nothing changed")
    new_digest = digest(usable)
    other_idents = {c.ident() for c in others}
    if (new_digest == src.digest and set(mine) <= {p.id for p, _ in usable}
            and all(p.id in mine or e.ident() in other_idents for p, e in usable)):
        return False, [f"source {name}: no change"]

    lines = [f"skipped {v}: {k}" for k, v in skipped.items()]
    want_ids = {p.id for p, _ in usable}
    removed = [c.name for i, c in mine.items() if i not in want_ids]
    work = state if not dry_run else state.copy()
    gone = work.remove(removed)
    lines += [f"unpinned port {p} (its connection {n} is gone)" for p, n in sorted(gone.items())]
    if removed:
        lines.append("removed: " + ", ".join(removed))
    other_ids = {c.ident(): c.name for c in work.connections
                 if not (c.origin.kind == "source" and c.origin.ref == name)}
    added, updated, renamed = [], [], []
    order = []
    for p, e in usable:
        c = work.get(mine[p.id].name) if p.id in mine and mine[p.id].name not in removed else None
        if e.ident() in other_ids:
            lines.append(f"skipped {p.remarks or p.id[:8]}: already there as "
                         f"{other_ids[e.ident()]}")
            if c is not None:
                work.remove([c.name])
                removed.append(c.name)
            continue
        if c is None:
            taken = set(work.names())
            c = Connection(new_name(p.remarks, e.protocol, taken), e, remark=p.remarks,
                           origin=Origin("source", name, p.id))
            work.connections.append(c)
            added.append(c.name)
        else:
            if c.endpoint is None or c.endpoint.to_dict() != e.to_dict():
                c.endpoint, c.raw, c.raw_core, c.test = e, None, None, None
                updated.append(c.name)
            if c.remark != p.remarks:
                taken = set(work.names()) - {c.name}
                new = new_name(p.remarks, e.protocol, taken)
                if new != c.name:
                    renamed.append(f"{c.name} -> {new}")
                    work.rename(c.name, new)
                c.remark = p.remarks
        other_ids[e.ident()] = c.name
        order.append(c.name)
    # This source's connections in v2rayN's order, after the others.
    pos = {n: i for i, n in enumerate(order)}
    work.connections.sort(key=lambda c: pos.get(c.name, -1) if c.origin.kind == "source"
                          and c.origin.ref == name else -1)
    if not work.connections and managed:
        raise SourceError(f"source {name}: that would leave no connections; nothing changed")
    if added:
        lines.append("added: " + ", ".join(added))
    if updated:
        lines.append("updated: " + ", ".join(updated))
    if renamed:
        lines.append("renamed: " + ", ".join(renamed))
    lines.append(f"source {name}: {len(order)} connections")
    if not dry_run:
        src.digest = new_digest
    return True, lines


# ---------- where the database is ----------

def default_db(paths):
    """v2rayN's database of the user who ran sudo, or the only one under /home."""
    user = os.environ.get("SUDO_USER")
    if user and user != "root":
        import pwd
        try:
            home = pwd.getpwnam(user).pw_dir
            p = paths.under(home, DB_REL)
            if os.path.isfile(p):
                return p
        except KeyError:
            pass
    found = []
    base = paths.under("home")
    with contextlib.suppress(OSError):
        for d in sorted(os.listdir(base)):
            p = os.path.join(base, d, DB_REL)
            if os.path.isfile(p):
                found.append(p)
    if len(found) == 1:
        return found[0]
    if found:
        raise SourceError("more than one v2rayN database; say which with --db PATH")
    raise SourceError("no v2rayN database found; give it with --db PATH")


def unit_names(name):
    return f"proxyctl-source-{name}.service", f"proxyctl-source-{name}.path"


def units(cmd, name, db):
    service = f"""[Unit]
Description=proxyctl: mirror v2rayN's profiles (source {name})

[Service]
Type=oneshot
ExecStart={cmd} -q source sync {name}
"""
    path = f"""[Unit]
Description=proxyctl: watch v2rayN's database (source {name})

[Path]
PathChanged={db}
PathChanged={db}-wal
Unit={unit_names(name)[0]}

[Install]
WantedBy=multi-user.target
"""
    return service, path
