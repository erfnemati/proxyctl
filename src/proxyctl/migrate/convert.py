"""The old files -> proxyctl's config.toml (as text) and state.json (a State).

Nothing here touches the machine: it works on what `legacy.find()` read. Lines in `notes` say
what was mapped in a way worth knowing; `problems` stop `migrate run`.
"""
import ipaddress
import json
import re
from dataclasses import dataclass, field

from proxyctl import links, match, net, settings
from proxyctl.cores import xray
from proxyctl.migrate import legacy
from proxyctl.model import (
    Connection,
    DnsRule,
    GeoFile,
    GeoSource,
    Invalid,
    Origin,
    Route,
    Source,
    State,
    Subscription,
    TestResult,
    name_ok,
    new_name,
    slug,
)

# The old Xray manager always sent these direct; proxyctl has them as explicit routes.
ALWAYS = (Route(["geoip:ir"], "direct", True), Route(["geosite:ir"], "direct", True))
# Where the old manager took its geo files from (Iran's lists, as v2rayN uses).
GEO_URLS = {"geosite": "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/"
                       "download/geosite.dat",
            "geoip": "https://github.com/Chocolate4U/Iran-v2ray-rules/releases/latest/"
                     "download/geoip.dat"}


@dataclass
class Result:
    config: dict = field(default_factory=dict)      # nested, as TOML would read it
    state: State = field(default_factory=State)
    notes: list = field(default_factory=list)
    problems: list = field(default_factory=list)
    renamed: dict = field(default_factory=dict)     # old name -> new name

    def config_text(self):
        return to_toml(self.config)

    def settings(self):
        return settings.loads(self.config_text())


# ---------- a small TOML writer (only what config.toml needs) ----------

def _value(v):
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, int):
        return str(v)
    if isinstance(v, str):
        return json.dumps(v, ensure_ascii=False)
    if isinstance(v, list):
        return "[" + ", ".join(_value(x) for x in v) + "]"
    if isinstance(v, dict):
        return "{ " + ", ".join(f"{k} = {_value(x)}" for k, x in v.items()) + " }"
    raise TypeError(type(v).__name__)


def to_toml(d):
    head = ["# Written by proxyctl migrate from the earlier scripts' settings; every key is",
            "# explained in docs/config.md. Keys left out keep their defaults.", ""]
    out = []
    for k, v in d.items():
        if not isinstance(v, dict):
            out.append(f"{k} = {_value(v)}")
    for k, v in d.items():
        if isinstance(v, dict):
            out += ["", f"[{k}]"] + [f"{kk} = {_value(vv)}" for kk, vv in v.items()]
    return "\n".join(head + out).strip() + "\n"


# ---------- proxy.json ----------

def _origin(source, notes):
    """(Origin, source name or None) for the old `source` text."""
    source = str(source or "link")
    if source == "link":
        return Origin("link"), None
    if source == "import":
        return Origin("config"), None
    if source.startswith("sub:"):
        return Origin("sub", source[4:]), None
    if source == "v2rayn" or source.startswith("v2rayn:"):
        group = source.partition(":")[2]
        name = "v2rayn" if not group else (slug(f"v2rayn-{group}").lower()[:32] or "v2rayn")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name):
            name = "v2rayn"
        return Origin("source", name), name
    notes.append(f"a connection came from '{source}', which is unknown; it is kept as added "
                 "by hand")
    return Origin("link"), None


def _untagged(o):
    o = json.loads(json.dumps(o))
    o.pop("tag", None)
    return o


def _endpoint(c):
    """The Endpoint of an old connection when its link gives exactly its outbound."""
    link, obs = c.get("link"), c.get("outbounds") or []
    if not link or len(obs) != 1:
        return None
    try:
        _remark, e = links.parse(link)
        if xray.outbound(e) == _untagged(obs[0]):
            return e
    except (links.LinkError, xray.Unsupported, Invalid, ValueError, KeyError, TypeError):
        return None
    return None


def _test(t):
    if not isinstance(t, dict):
        return None
    try:
        return TestResult.from_dict({k: t[k] for k in ("ok", "ms", "mbs", "why", "at")
                                     if k in t})
    except Invalid:
        return None


def convert_state(old, r):
    """proxy.json -> r.state (connections, subscriptions, sources, routes, pins, active)."""
    s = r.state
    conns = old.get("connections")
    if not isinstance(conns, list):
        r.problems.append("proxy.json has no list of connections")
        return
    taken, raw = set(), []
    for i, c in enumerate(conns, 1):
        if not isinstance(c, dict) or not c.get("outbounds"):
            r.problems.append(f"connection {i} in proxy.json has no outbounds")
            continue
        old_name = str(c.get("name") or "")
        name = old_name if name_ok(old_name) and old_name not in taken \
            and old_name not in ("auto", "direct", "block") else None
        if name is None:
            name = new_name(old_name or c.get("remark") or "", "conn", taken)
            r.renamed[old_name] = name
            r.notes.append(f"connection {i} is renamed to {name} (its old name is not usable)")
        taken.add(name)
        origin, source = _origin(c.get("source"), r.notes)
        if source and source not in s.sources:
            s.sources[source] = Source("v2rayn", None, False)
        e = _endpoint(c)
        if e is not None:
            conn = Connection(name, e)
        else:
            conn = Connection(name, raw=json.loads(json.dumps(c["outbounds"])), raw_core="xray")
            raw.append(name)
        conn.remark = str(c.get("remark") or "")
        conn.origin = origin
        conn.test = _test(c.get("test"))
        s.connections.append(conn)
    if raw:
        r.notes.append(f"{len(raw)} connection(s) kept as Xray outbounds (no link, or the link "
                       "does not give the same outbound): " + ", ".join(raw))

    def rename(n):
        return r.renamed.get(n, n)

    subs = old.get("subscriptions") or {}
    for n, url in (subs.items() if isinstance(subs, dict) else []):
        sub_url = url if isinstance(url, str) else (url or {}).get("url")
        if not name_ok(str(n)) or not isinstance(sub_url, str) or "://" not in sub_url:
            r.problems.append("a subscription in proxy.json has a name or URL proxyctl cannot "
                              "use")
            continue
        s.subscriptions[n] = Subscription(sub_url, None)
    for c in s.connections:
        if c.origin.kind == "sub" and c.origin.ref not in s.subscriptions:
            r.notes.append(f"{c.name} came from a subscription that is gone; it is kept as "
                           "added by hand")
            c.origin = Origin("link")
    s.routes = [Route(list(x.match), x.via, x.always) for x in ALWAYS]
    for i, x in enumerate(old.get("routes") or [], 1):
        try:
            via = x.get("via")
            via = via if via in ("direct", "block") else rename(via)
            s.routes.append(Route.from_dict({"match": list(x.get("match") or []), "via": via},
                                            f"route {i}"))
        except (Invalid, match.BadMatch, AttributeError) as e:
            r.problems.append(f"route {i} in proxy.json: {e}")
    for port, n in (old.get("pins") or {}).items():
        if not str(port).isdigit() or not 1 <= int(port) <= 65535:
            r.problems.append(f"pin {port} in proxy.json is not a port")
            continue
        n = rename(n)
        if n not in s.names():
            r.notes.append(f"pin {port}: its connection is gone; the old script left the port "
                           "closed, proxyctl drops the pin")
            continue
        s.pins[int(port)] = n
    active = rename(str(old.get("active") or "auto"))
    s.active = active if active in s.names() else "auto"
    if not s.connections:
        r.problems.append("proxy.json has no connections; there is nothing to run")


# ---------- the guard config ----------

def _words(v):
    return [w for w in re.split(r"[\s,]+", v or "") if w]


def _cidr(text):
    try:
        return str(ipaddress.ip_network(text, strict=False))
    except ValueError:
        return None


def convert_guard(g, lg, r):
    """netguard.conf (evaluated) -> [guard] and [dns] of r.config, DNS rules and kill list."""
    s, cfg = r.state, r.config
    gs, ds = {}, {}
    ks = g.get("KILL_SWITCH") or "domains"
    if ks not in ("domains", "all"):
        r.problems.append("KILL_SWITCH is neither all nor domains")
    gs["kill_switch"] = ks
    users = _words(g.get("ALLOW_USERS"))
    if lg.managed and lg.core_user in users:
        users.remove(lg.core_user)
        r.notes.append(f"ALLOW_USERS: {lg.core_user} (the old core's user) is left out; the "
                       "new core's user is always allowed")
    gs["allow_users"] = users
    gs["allow_groups"] = _words(g.get("ALLOW_GROUPS"))
    allow = []
    for x in _words(g.get("DIRECT_ALLOW")):
        c = _cidr(x)
        if c is None:
            r.problems.append("DIRECT_ALLOW has an entry that is not an address or CIDR")
        else:
            allow.append(x)
    gs["direct_allow"] = allow
    gs["block_forward"] = (g.get("BLOCK_FORWARD") or "yes") == "yes"
    own = "/" + legacy.CONFIG
    configs = [p for p in _words(g.get("PROXY_CONFIGS")) if not (lg.managed and p == own)]
    if configs:
        gs["external_configs"] = configs
    wg = _words(g.get("WG_CONNECTIONS"))
    base = g.get("WG_MARK_BASE") or "51820"
    if wg or base != "51820":
        if not base.isdigit():
            r.problems.append("WG_MARK_BASE is not a number")
            base = "51820"
        gs["wireguard"] = {"connections": wg, "mark_base": int(base)}

    iran = g.get("IRAN_DNS") or "auto"
    ds["network_servers"] = "auto" if iran == "auto" else _words(iran)
    other = g.get("OTHER_DNS") or ""
    ds["other"] = {"": "auto", "doh": "proxy", "network": "network"}.get(other)
    if ds["other"] is None:
        r.problems.append("OTHER_DNS is neither doh, network nor empty")
        ds["other"] = "auto"
    doh = []
    for e in _words(g.get("REMOTE_DNS")):
        ip, _, name = e.partition("=")
        if not ip or not name:
            r.problems.append("REMOTE_DNS has an entry that is not IP=NAME")
            continue
        doh.append({"ip": ip, "name": name})
    ds["doh"] = doh
    resolvers, by_key = [], {}
    for e in _words(g.get("INTERNAL_DNS")):
        m = re.fullmatch(r"([^=@]+)=([^@]+)@(.+)", e)
        if not m:
            r.problems.append("INTERNAL_DNS has an entry that is not DOMAIN=DNS@CONNECTION")
            continue
        dom, servers, conns = m.group(1), m.group(2).split(","), m.group(3).split(",")
        key = (tuple(servers), tuple(conns))
        if key not in by_key:
            name = f"internal{len(resolvers) + 1}"
            by_key[key] = name
            resolvers.append({"name": name, "servers": servers, "when_connection": conns})
        s.dns.append(DnsRule([f"domain:{dom}"], by_key[key]))
    if resolvers:
        ds["resolver"] = resolvers
        r.notes.append("INTERNAL_DNS: resolvers " + ", ".join(x["name"] for x in resolvers)
                       + " (rename them in config.toml and with proxyctl dns if you like)")
    direct = [f"domain:{d}" for d in _words(g.get("DIRECT_DOMAINS"))]
    direct += [f"geosite:{c}" for c in _words(g.get("DIRECT_GEOSITE"))]
    if direct:
        s.dns.append(DnsRule(direct, "network"))
    geofile = g.get("GEOSITE_FILE") or ""
    if geofile and geofile != "/" + legacy.ASSETS + "/geosite.dat":
        r.notes.append("GEOSITE_FILE is not the old core's; proxyctl reads the geo source "
                       "'default' instead")
    kill = [f"domain:{d}" for d in _words(g.get("KILL_DOMAINS"))]
    for c in _words(g.get("KILL_CIDRS")):
        if _cidr(c) is None:
            r.problems.append("KILL_CIDRS has an entry that is not a CIDR")
        else:
            kill.append(c)
    s.kill = list(dict.fromkeys(kill))
    for rule in s.dns:
        try:
            match.check(rule.match, match.DNS, "DNS rule")
        except match.BadMatch as e:
            r.problems.append(str(e))
    try:
        match.check(s.kill, match.KILL, "kill list")
    except match.BadMatch as e:
        r.problems.append(str(e))
    if g.get("V2RAYN_USER"):
        r.notes.append("V2RAYN_USER is not used by proxyctl; see proxyctl guard wrap")
    cfg["guard"] = gs
    cfg["dns"] = ds


# ---------- everything ----------

def convert(lg, geo_hashes=None):
    """A Result from a Legacy. `geo_hashes` maps geoip.dat/geosite.dat to their SHA-256."""
    r = Result()
    cfg = r.config
    proxy = {}
    if lg.managed:
        cfg["mode"] = "managed"
        proxy["port"] = lg.port
        proxy["api_port"] = lg.api_port
        convert_state(lg.proxy_state, r)
        if lg.guard and lg.guard.get("PROXY") and lg.guard["PROXY"] != f"127.0.0.1:{lg.port}":
            r.problems.append("the guard config's PROXY is not the old core's port")
    else:
        cfg["mode"] = "external"
        host, _, port = (lg.guard or {}).get("PROXY", "127.0.0.1:10808").rpartition(":")
        if not port.isdigit():
            r.problems.append("PROXY in the guard config is not HOST:PORT")
            port = "10808"
        proxy["address"] = host.strip("[]") or "127.0.0.1"
        proxy["port"] = int(port)
        if proxy["port"] == 10809:
            proxy["api_port"] = 10810
    nop = [x for x in (lg.env.get("NO_PROXY_LIST") or "").split(",") if x]
    if nop:
        proxy["no_proxy"] = nop
    cfg["proxy"] = proxy
    if lg.guard is not None:
        convert_guard(lg.guard, lg, r)
    if lg.geo:
        src = GeoSource()
        for kind in ("geosite", "geoip"):
            name = f"{kind}.dat"
            if name in lg.geo:
                version = lg.geo_version or "from the earlier install"
                url = GEO_URLS[kind] if lg.geo_version else None
                setattr(src, kind, GeoFile(url, version, (geo_hashes or {}).get(name)))
        r.state.geo["default"] = src
    try:
        r.settings()
    except settings.BadConfig as e:
        r.problems.append(f"the new config.toml would not read: {e}")
    try:
        State.from_dict(r.state.to_dict())
    except Invalid as e:
        r.problems.append(f"the new state.json would not read: {e}")
    return r


def hashes(lg):
    out = {}
    for name, path in lg.geo.items():
        with open(path, "rb") as f:
            out[name] = net.sha256(f.read())
    return out
