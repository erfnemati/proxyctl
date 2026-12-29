"""The data model: what state.json holds, as dataclasses.

Everything here is pure: no file or system access. `State.from_dict` validates what it reads and
raises `Invalid` with a message that is safe to print (it never quotes a secret).
"""
import copy
import json
import re
from dataclasses import dataclass, field

from proxyctl import match

SCHEMA_VERSION = 1
PROTOCOLS = ("vless", "vmess", "trojan", "shadowsocks", "socks", "http")
ORIGIN_KINDS = ("link", "sub", "source", "config")
RESERVED_NAMES = ("auto", "direct", "block")   # these mean something else after use/--via
ROUTE_TARGETS = ("auto", "direct", "block")
NAME_MAX = 40


class Invalid(ValueError):
    """A value that does not fit the model. The message is safe to print."""


# ---------- names ----------

_NAME_RE = re.compile(r"[\w.-]+")


def name_ok(name):
    """A shell-safe connection name: letters of any script, digits, '.', '_' and '-'; not only
    digits (those mean list numbers), not starting with '-' or '.', not a reserved word."""
    return (isinstance(name, str) and 0 < len(name) <= NAME_MAX and bool(_NAME_RE.fullmatch(name))
            and not name.isdigit() and name[0] not in "-." and name not in RESERVED_NAMES)


def slug(text):
    """Turn a remark into a name: other characters become '-', and it is cut to NAME_MAX."""
    return re.sub(r"[^\w.-]+", "-", text or "").strip("-.")[:NAME_MAX].rstrip("-.")


def new_name(remark, fallback, taken):
    """A unique, valid name from a remark; `taken` (a set) gets the new name added.

    A name that is only digits gets the fallback (usually the protocol) in front; a name that is
    already taken gets -2, -3 and so on."""
    base = slug(remark) or slug(fallback) or "conn"
    if base.isdigit():
        base = f"{slug(fallback) or 'conn'}-{base}"
    if base in RESERVED_NAMES:
        base = f"{base}-1"
    base = base[:NAME_MAX - 4]
    name, i = base, 2
    while name in taken:
        name, i = f"{base}-{i}", i + 1
    taken.add(name)
    return name


# ---------- helpers for validation ----------

def _need(d, key, kind, where, default=...):
    if key not in d:
        if default is ...:
            raise Invalid(f"{where}: '{key}' is missing")
        return copy.deepcopy(default)
    v = d[key]
    if kind is int and isinstance(v, bool):
        raise Invalid(f"{where}: '{key}' must be a number")
    if not isinstance(v, kind):
        raise Invalid(f"{where}: '{key}' has the wrong type")
    return v


def _only(d, keys, where):
    extra = set(d) - set(keys)
    if extra:
        raise Invalid(f"{where}: unknown key(s): {', '.join(sorted(extra))}")


def _check(texts, allowed, where, empty_ok=False):
    if empty_ok and texts == []:
        return []
    try:
        return match.check(texts, allowed, where)
    except match.BadMatch as e:
        raise Invalid(str(e)) from None


def _port(v, where):
    if isinstance(v, bool) or not isinstance(v, int) or not 1 <= v <= 65535:
        raise Invalid(f"{where}: a port must be a number from 1 to 65535")
    return v


# ---------- connections ----------

@dataclass
class Endpoint:
    """The core-neutral form of a connection: the fields of a share link.

    `params` holds the share-link query parameters (type, security, sni, host, path, flow, ...)
    as strings; vmess and shadowsocks links are mapped onto the same keys."""
    protocol: str
    address: str
    port: int
    secret: str = ""
    params: dict = field(default_factory=dict)

    def ident(self):
        """What makes two connections the same server: protocol, address, port and key."""
        return (self.protocol, self.address.lower(), self.port, self.secret)

    def to_dict(self):
        return {"protocol": self.protocol, "address": self.address, "port": self.port,
                "secret": self.secret, "params": dict(self.params)}

    @classmethod
    def from_dict(cls, d, where="endpoint"):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("protocol", "address", "port", "secret", "params"), where)
        proto = _need(d, "protocol", str, where)
        if proto not in PROTOCOLS:
            raise Invalid(f"{where}: unknown protocol '{proto}'")
        addr = _need(d, "address", str, where)
        if not addr or any(c.isspace() for c in addr):
            raise Invalid(f"{where}: bad address")
        params = _need(d, "params", dict, where, {})
        if not all(isinstance(k, str) and isinstance(v, str) for k, v in params.items()):
            raise Invalid(f"{where}: params must map text to text")
        return cls(proto, addr, _port(d.get("port"), where), _need(d, "secret", str, where, ""),
                   params)


@dataclass
class Origin:
    """Where a connection came from: a link added by hand, a subscription (ref = its name), a
    source such as v2rayN (ref = source name, id = the row id there) or a core config."""
    kind: str = "link"
    ref: str | None = None
    id: str | None = None

    def to_dict(self):
        d = {"kind": self.kind}
        if self.ref is not None:
            d["ref"] = self.ref
        if self.id is not None:
            d["id"] = self.id
        return d

    @classmethod
    def from_dict(cls, d, where="origin"):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("kind", "ref", "id"), where)
        kind = _need(d, "kind", str, where)
        if kind not in ORIGIN_KINDS:
            raise Invalid(f"{where}: unknown kind '{kind}'")
        ref, ident = d.get("ref"), d.get("id")
        for k, v in (("ref", ref), ("id", ident)):
            if v is not None and not isinstance(v, str):
                raise Invalid(f"{where}: '{k}' must be text")
        if kind in ("sub", "source") and not ref:
            raise Invalid(f"{where}: a {kind} origin needs 'ref'")
        return cls(kind, ref, ident)


@dataclass
class TestResult:
    """The last test of a connection. `mbs` is the speed in MB/s; `speed_failed` means a speed
    test ran and got nothing (stored as "mbs": null)."""
    ok: bool
    ms: int | None = None
    mbs: float | None = None
    speed_failed: bool = False
    why: str | None = None
    at: str | None = None

    def to_dict(self):
        d = {"ok": self.ok}
        if self.ms is not None:
            d["ms"] = self.ms
        if self.mbs is not None:
            d["mbs"] = self.mbs
        elif self.speed_failed:
            d["mbs"] = None
        if self.why:
            d["why"] = self.why
        if self.at:
            d["at"] = self.at
        return d

    @classmethod
    def from_dict(cls, d, where="test"):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("ok", "ms", "mbs", "why", "at"), where)
        ok = _need(d, "ok", bool, where)
        ms, mbs = d.get("ms"), d.get("mbs")
        if ms is not None and (isinstance(ms, bool) or not isinstance(ms, int)):
            raise Invalid(f"{where}: 'ms' must be a number")
        if mbs is not None and (isinstance(mbs, bool) or not isinstance(mbs, (int, float))):
            raise Invalid(f"{where}: 'mbs' must be a number")
        return cls(ok, ms, mbs, "mbs" in d and mbs is None, d.get("why"), d.get("at"))


@dataclass
class Connection:
    """One way out. Either `endpoint` (usable by any core that supports it) or `raw`: outbounds
    imported from a core config, chained ones included, which only that core can run."""
    name: str
    endpoint: Endpoint | None = None
    raw: list | None = None
    remark: str = ""
    origin: Origin = field(default_factory=Origin)
    test: TestResult | None = None
    raw_core: str | None = None

    def ident(self):
        if self.endpoint is not None:
            return self.endpoint.ident()
        return ("raw", json.dumps(self.raw[0] if self.raw else None, sort_keys=True))

    def protocol(self):
        if self.endpoint is not None:
            return self.endpoint.protocol
        first = (self.raw or [{}])[0]
        return str(first.get("protocol") or "raw")

    def to_dict(self):
        d = {"name": self.name}
        if self.remark:
            d["remark"] = self.remark
        if self.test is not None:
            d["test"] = self.test.to_dict()
        d["origin"] = self.origin.to_dict()
        if self.endpoint is not None:
            d["endpoint"] = self.endpoint.to_dict()
        else:
            d["raw"] = copy.deepcopy(self.raw)
            d["raw_core"] = self.raw_core
        return d

    @classmethod
    def from_dict(cls, d, where="connection"):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("name", "remark", "test", "origin", "endpoint", "raw", "raw_core"), where)
        name = _need(d, "name", str, where)
        if not name_ok(name):
            raise Invalid(f"{where}: '{name}' is not a usable name")
        where = f"connection {name}"
        ep = Endpoint.from_dict(d["endpoint"], where) if "endpoint" in d else None
        raw = d.get("raw")
        if (ep is None) == (raw is None):
            raise Invalid(f"{where}: needs exactly one of 'endpoint' and 'raw'")
        if raw is not None and (not isinstance(raw, list) or not raw
                                or not all(isinstance(o, dict) for o in raw)):
            raise Invalid(f"{where}: 'raw' must be a list of outbounds")
        raw_core = d.get("raw_core")
        if raw is not None and not isinstance(raw_core, str):
            raise Invalid(f"{where}: 'raw' needs 'raw_core', the core it was imported for")
        test = TestResult.from_dict(d["test"], where) if d.get("test") is not None else None
        origin = Origin.from_dict(d.get("origin", {"kind": "link"}), where)
        return cls(name, ep, copy.deepcopy(raw), _need(d, "remark", str, where, ""), origin, test,
                   raw_core if raw is not None else None)


# ---------- the rest of the state ----------

@dataclass
class Subscription:
    url: str
    user_agent: str | None = None

    def to_dict(self):
        return {"url": self.url, "user_agent": self.user_agent}

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("url", "user_agent"), where)
        url = _need(d, "url", str, where)
        if "://" not in url:
            raise Invalid(f"{where}: 'url' is not a URL")
        ua = d.get("user_agent")
        if ua is not None and not isinstance(ua, str):
            raise Invalid(f"{where}: 'user_agent' must be text")
        return cls(url, ua)


@dataclass
class Source:
    """An outside program whose profiles are imported or mirrored (v2rayN for now)."""
    kind: str
    db: str | None = None
    sync: bool = False
    digest: str | None = None
    options: dict = field(default_factory=dict)

    def to_dict(self):
        d = {"kind": self.kind, "db": self.db, "sync": self.sync, "digest": self.digest}
        if self.options:
            d["options"] = dict(self.options)
        return d

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("kind", "db", "sync", "digest", "options"), where)
        return cls(_need(d, "kind", str, where), d.get("db"), bool(d.get("sync", False)),
                   d.get("digest"), _need(d, "options", dict, where, {}))


def _via_ok(via):
    return via in ROUTE_TARGETS or name_ok(via)


@dataclass
class Route:
    """Send what matches through one connection (by name), the fastest one (auto), direct, or
    nowhere (block).
    `always` routes come before pinned ports (for example a region's own sites, direct)."""
    match: list
    via: str
    always: bool = False

    def to_dict(self):
        return {"match": list(self.match), "via": self.via, "always": self.always}

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("match", "via", "always"), where)
        via = _need(d, "via", str, where)
        if not _via_ok(via):
            raise Invalid(f"{where}: 'via' must be a connection name, auto, direct or "
                          "block")
        ms = _check(_need(d, "match", list, where), match.ROUTE, where)
        return cls(ms, via, bool(_need(d, "always", bool, where, False)))


@dataclass
class DnsRule:
    """Which DNS answers names: network, proxy or a named resolver from config.toml."""
    match: list
    via: str

    def to_dict(self):
        return {"match": list(self.match), "via": self.via}

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("match", "via"), where)
        via = _need(d, "via", str, where)
        if not re.fullmatch(r"[A-Za-z0-9_.-]+", via):
            raise Invalid(f"{where}: 'via' must be network, proxy or a resolver name")
        return cls(_check(_need(d, "match", list, where), match.DNS, where), via)


@dataclass
class GeoFile:
    url: str | None = None
    version: str | None = None
    sha256: str | None = None

    def to_dict(self):
        return {k: v for k, v in (("url", self.url), ("version", self.version),
                                  ("sha256", self.sha256)) if v is not None}

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("url", "version", "sha256"), where)
        for k in ("url", "version", "sha256"):
            if d.get(k) is not None and not isinstance(d[k], str):
                raise Invalid(f"{where}: '{k}' must be text")
        return cls(d.get("url"), d.get("version"), d.get("sha256"))


@dataclass
class GeoSource:
    """A pair of geo files. The source "default" is what plain geosite:NAME and geoip:CC use."""
    geosite: GeoFile | None = None
    geoip: GeoFile | None = None

    def to_dict(self):
        d = {}
        if self.geosite is not None:
            d["geosite"] = self.geosite.to_dict()
        if self.geoip is not None:
            d["geoip"] = self.geoip.to_dict()
        return d

    @classmethod
    def from_dict(cls, d, where):
        if not isinstance(d, dict):
            raise Invalid(f"{where}: must be an object")
        _only(d, ("geosite", "geoip"), where)
        return cls(*(GeoFile.from_dict(d[k], f"{where} {k}") if d.get(k) is not None else None
                     for k in ("geosite", "geoip")))


def unpinned_lines(gone):
    """What to say about the pins State.remove() took away ({port: connection name})."""
    return [f"unpinned port {p} (it went through {n})" for p, n in sorted(gone.items())]


GEO_SOURCE_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")


@dataclass
class State:
    version: int = SCHEMA_VERSION
    active: str = "auto"
    connections: list = field(default_factory=list)
    subscriptions: dict = field(default_factory=dict)
    sources: dict = field(default_factory=dict)
    routes: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    pins: dict = field(default_factory=dict)       # port (int) -> connection name
    kill: list = field(default_factory=list)
    geo: dict = field(default_factory=dict)        # source name -> GeoSource

    # ----- lookups -----

    def names(self):
        return [c.name for c in self.connections]

    def get(self, name):
        for c in self.connections:
            if c.name == name:
                return c
        return None

    def from_origin(self, kind, ref):
        """The connections that came from one subscription ("sub") or source ("source")."""
        return [c for c in self.connections
                if c.origin.kind == kind and c.origin.ref == ref]

    def copy(self):
        return State.from_dict(self.to_dict())

    def active_name(self):
        """The connection `use` chose, or None for auto (also when that one is gone)."""
        return self.active if self.active in self.names() else None

    def auto_routes(self):
        """True when a route sends traffic through the fastest connection, whatever `use` says."""
        return any(r.via == "auto" for r in self.routes)

    # ----- changes that keep references right -----

    def remove(self, names):
        """Remove connections. Their pins go too and are returned as {port: name}; `active`
        falls back to auto. Routes keep the name and block until it comes back (fail closed)."""
        names = set(names)
        self.connections = [c for c in self.connections if c.name not in names]
        gone = {p: n for p, n in self.pins.items() if n in names}
        for p in gone:
            del self.pins[p]
        if self.active in names:
            self.active = "auto"
        return gone

    def rename(self, old, new):
        if not name_ok(new):
            raise Invalid(f"'{new}' is not a usable name")
        if self.get(new) is not None:
            raise Invalid(f"there is already a connection named {new}")
        conn = self.get(old)
        if conn is None:
            raise Invalid(f"no such connection: {old}")
        conn.name = new
        if self.active == old:
            self.active = new
        for p, n in self.pins.items():
            if n == old:
                self.pins[p] = new
        for r in self.routes:
            if r.via == old:
                r.via = new

    def dangling_routes(self):
        """(number, route) of routes whose connection is gone, so they block."""
        names = set(self.names())
        return [(i, r) for i, r in enumerate(self.routes, 1)
                if r.via not in ROUTE_TARGETS and r.via not in names]

    # ----- (de)serialising -----

    def to_dict(self):
        return {
            "version": self.version,
            "active": self.active,
            "connections": [c.to_dict() for c in self.connections],
            "subscriptions": {k: v.to_dict() for k, v in self.subscriptions.items()},
            "sources": {k: v.to_dict() for k, v in self.sources.items()},
            "routes": [r.to_dict() for r in self.routes],
            "dns": [r.to_dict() for r in self.dns],
            "pins": {str(p): n for p, n in sorted(self.pins.items())},
            "kill": list(self.kill),
            "geo": {k: v.to_dict() for k, v in self.geo.items()},
        }

    @classmethod
    def from_dict(cls, d):
        where = "state"
        if not isinstance(d, dict):
            raise Invalid("state: must be an object")
        _only(d, ("version", "active", "connections", "subscriptions", "sources", "routes",
                  "dns", "pins", "kill", "geo"), where)
        version = _need(d, "version", int, where)
        if version != SCHEMA_VERSION:
            raise Invalid(f"state: schema version {version}, expected {SCHEMA_VERSION}")
        active = _need(d, "active", str, where, "auto")
        if active != "auto" and not name_ok(active):
            raise Invalid("state: 'active' must be auto or a connection name")
        conns = [Connection.from_dict(c, f"connection {i}")
                 for i, c in enumerate(_need(d, "connections", list, where, []), 1)]
        seen = set()
        for c in conns:
            if c.name in seen:
                raise Invalid(f"state: two connections are named {c.name}")
            seen.add(c.name)
        subs = {}
        for k, v in _need(d, "subscriptions", dict, where, {}).items():
            if not name_ok(k):
                raise Invalid(f"state: '{k}' is not a usable subscription name")
            subs[k] = Subscription.from_dict(v, f"subscription {k}")
        sources = {k: Source.from_dict(v, f"source {k}")
                   for k, v in _need(d, "sources", dict, where, {}).items()}
        routes = [Route.from_dict(r, f"route {i}")
                  for i, r in enumerate(_need(d, "routes", list, where, []), 1)]
        dns = [DnsRule.from_dict(r, f"dns rule {i}")
               for i, r in enumerate(_need(d, "dns", list, where, []), 1)]
        pins = {}
        for p, n in _need(d, "pins", dict, where, {}).items():
            if not str(p).isdigit():
                raise Invalid(f"state: pin '{p}' is not a port")
            port = _port(int(p), f"pin {p}")
            if not isinstance(n, str) or not name_ok(n):
                raise Invalid(f"state: pin {p} must name a connection")
            pins[port] = n
        kill = _check(_need(d, "kill", list, where, []), match.KILL, "kill list", empty_ok=True)
        geo = {}
        for k, v in _need(d, "geo", dict, where, {}).items():
            if not GEO_SOURCE_RE.fullmatch(k):
                raise Invalid(f"state: '{k}' is not a usable geo source name")
            geo[k] = GeoSource.from_dict(v, f"geo source {k}")
        return cls(version, active, conns, subs, sources, routes, dns, pins, kill, geo)
