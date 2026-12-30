"""config.toml: the settings a person writes and proxyctl only reads.

`load(path)` returns defaults when the file does not exist yet. Unknown keys and wrong types
are refused with the key's full name, so a typo never passes silently. Every key is explained in
docs/config.md.
"""
import ipaddress
import re
import tomllib
from dataclasses import dataclass, field

MODES = ("managed", "external")
KILL_SWITCH = ("domains", "all")
OTHER_DNS = ("proxy", "network", "auto")
CORE_KINDS = ("xray",)
INTERVALS = ("hourly", "daily", "weekly")


class BadConfig(ValueError):
    """config.toml cannot be used. The message names the key and is safe to print."""


@dataclass
class CoreSettings:
    kind: str = "xray"
    probe_url: str = "https://www.gstatic.com/generate_204"
    probe_interval: str = "5m"
    speed_url: str = "https://cachefly.cachefly.net/50mb.test"
    releases: str = "https://api.github.com/repos/XTLS/Xray-core/releases"
    user: str = "_proxyctl"


@dataclass
class ProxySettings:
    address: str = "127.0.0.1"
    port: int = 10808
    api_port: int = 10809
    no_proxy: list = field(default_factory=lambda: ["localhost", "127.0.0.1", "::1", ".local"])


@dataclass
class WireGuardSettings:
    connections: list = field(default_factory=list)
    mark_base: int = 51820


@dataclass
class GuardSettings:
    kill_switch: str = "domains"
    allow_users: list = field(default_factory=list)
    allow_groups: list = field(default_factory=list)
    allow_programs: list = field(default_factory=list)        # Windows: program files or folders
    direct_allow: list = field(default_factory=list)
    block_forward: bool = True
    forward_allow_from: list = field(default_factory=list)    # interface names; "wg*" a prefix
    external_configs: list = field(default_factory=list)
    trial_seconds: int = 120
    wireguard: WireGuardSettings = field(default_factory=WireGuardSettings)


@dataclass
class DohServer:
    ip: str
    name: str


@dataclass
class Resolver:
    name: str
    servers: list
    when_connection: list = field(default_factory=list)


def _default_doh():
    return [DohServer("1.1.1.1", "cloudflare-dns.com"), DohServer("8.8.8.8", "dns.google")]


@dataclass
class DnsSettings:
    network_servers: object = "auto"     # "auto" or a list of addresses
    other: str = "auto"
    doh: list = field(default_factory=_default_doh)
    resolver: list = field(default_factory=list)

    def resolver_names(self):
        return [r.name for r in self.resolver]


def _default_git_hosts():
    return ["github.com", "gitlab.com"]


@dataclass
class ToolSettings:
    git_hosts: list = field(default_factory=_default_git_hosts)


@dataclass
class DoctorSettings:
    """The real requests `doctor` makes."""
    shell_url: str = "https://pypi.org/simple/"
    apt_url: str = "https://download.docker.com/linux/debian/gpg"
    git_url: str = "https://github.com/git/git.git"
    ssh_host: str = "gitlab.com"
    docker_image: str = "hello-world:latest"
    claude_url: str = "https://api.anthropic.com/v1/models"


@dataclass
class UpdateSettings:
    """Automatic updates: the switch, how often, and which parts."""
    auto: bool = True
    interval: str = "daily"
    geo: bool = True
    subs: bool = True
    core: bool = False
    self: bool = False
    self_releases: str = "https://api.github.com/repos/erfnemati/proxyctl/releases"


@dataclass
class CompletionSettings:
    names: bool = True


@dataclass
class Settings:
    mode: str = "managed"
    core: CoreSettings = field(default_factory=CoreSettings)
    proxy: ProxySettings = field(default_factory=ProxySettings)
    guard: GuardSettings = field(default_factory=GuardSettings)
    dns: DnsSettings = field(default_factory=DnsSettings)
    tools: ToolSettings = field(default_factory=ToolSettings)
    doctor: DoctorSettings = field(default_factory=DoctorSettings)
    update: UpdateSettings = field(default_factory=UpdateSettings)
    completion: CompletionSettings = field(default_factory=CompletionSettings)

    @property
    def managed(self):
        return self.mode == "managed"


# ---------- reading ----------

_PLAIN = re.compile(r"[\w.:/*\[\]-]+")
_GIT_HOST = re.compile(r"(https?://[\w.\[\]:-]+/?|[\w.-]+)")
_PLAIN_URL = re.compile(r"[\w.:/?=&~+@\[\]-]*[\w/\]]")
_IFNAME = re.compile(r"[A-Za-z0-9_.-]{1,15}\*?")     # Linux allows 15 characters; "*" a prefix


def _take(table, key, kind, where, default):
    if key not in table:
        return default
    v = table[key]
    name = f"{where}.{key}" if where else key
    if kind is int and (isinstance(v, bool) or not isinstance(v, int)):
        raise BadConfig(f"{name} must be a whole number")
    if kind is list:
        if not isinstance(v, list):
            raise BadConfig(f"{name} must be a list")
        return v
    if not isinstance(v, kind):
        raise BadConfig(f"{name} must be {_KIND_TEXT.get(kind, kind.__name__)}")
    return v


_KIND_TEXT = {str: "text", bool: "true or false", dict: "a table"}


def _no_extra(table, keys, where):
    extra = sorted(set(table) - set(keys))
    if extra:
        prefix = f"{where}." if where else ""
        raise BadConfig("unknown key(s): " + ", ".join(prefix + k for k in extra))


def _strings(v, name):
    if not all(isinstance(x, str) and x for x in v):
        raise BadConfig(f"{name} must be a list of text")
    return list(v)


def _choice(v, options, name):
    if v not in options:
        raise BadConfig(f"{name} must be one of: {', '.join(options)}")
    return v


def _port(v, name):
    if not 1 <= v <= 65535:
        raise BadConfig(f"{name} must be a port from 1 to 65535")
    return v


def _address(v, name):
    try:
        return str(ipaddress.ip_address(v))
    except ValueError:
        raise BadConfig(f"{name}: '{v}' is not an IP address") from None


def _cidrs(v, name):
    out = []
    for x in _strings(v, name):
        try:
            out.append(str(ipaddress.ip_network(x, strict=False)))
        except ValueError:
            raise BadConfig(f"{name}: '{x}' is not an address or CIDR") from None
    return out


def _url(v, name):
    if not re.match(r"https?://[^\s/]+", v):
        raise BadConfig(f"{name} must be an http(s) URL")
    return v


def from_dict(d):
    """Settings from a parsed TOML document (a dict)."""
    _no_extra(d, ("mode", "core", "proxy", "guard", "dns", "tools", "doctor", "update",
                 "completion"), "")
    s = Settings()
    s.mode = _choice(_take(d, "mode", str, "", s.mode), MODES, "mode")

    c = _take(d, "core", dict, "", {})
    _no_extra(c, ("kind", "probe_url", "probe_interval", "speed_url", "releases", "user"), "core")
    s.core.kind = _choice(_take(c, "kind", str, "core", s.core.kind), CORE_KINDS, "core.kind")
    s.core.probe_url = _url(_take(c, "probe_url", str, "core", s.core.probe_url), "core.probe_url")
    s.core.probe_interval = _take(c, "probe_interval", str, "core", s.core.probe_interval)
    if not re.fullmatch(r"\d+[smh]", s.core.probe_interval):
        raise BadConfig("core.probe_interval must look like 30s, 5m or 1h")
    s.core.speed_url = _url(_take(c, "speed_url", str, "core", s.core.speed_url), "core.speed_url")
    s.core.releases = _url(_take(c, "releases", str, "core", s.core.releases), "core.releases")
    s.core.user = _take(c, "user", str, "core", s.core.user)
    if not re.fullmatch(r"[a-z_][a-z0-9_-]{0,31}", s.core.user):
        raise BadConfig("core.user must be a system user name")

    p = _take(d, "proxy", dict, "", {})
    _no_extra(p, ("address", "port", "api_port", "no_proxy"), "proxy")
    s.proxy.address = _address(_take(p, "address", str, "proxy", s.proxy.address),
                               "proxy.address")
    s.proxy.port = _port(_take(p, "port", int, "proxy", s.proxy.port), "proxy.port")
    s.proxy.api_port = _port(_take(p, "api_port", int, "proxy", s.proxy.api_port),
                             "proxy.api_port")
    if s.proxy.port == s.proxy.api_port:
        raise BadConfig("proxy.port and proxy.api_port must differ")
    s.proxy.no_proxy = _strings(_take(p, "no_proxy", list, "proxy", s.proxy.no_proxy),
                                "proxy.no_proxy")
    for x in s.proxy.no_proxy:   # these end up in /etc/environment, sudoers and unit files
        if not _PLAIN.fullmatch(x):
            raise BadConfig(f"proxy.no_proxy: '{x}' is not a host name, address or CIDR")

    comp = _take(d, "completion", dict, "", {})
    _no_extra(comp, ("names",), "completion")
    s.completion.names = _take(comp, "names", bool, "completion", s.completion.names)

    u = _take(d, "update", dict, "", {})
    switches = ("auto", "geo", "subs", "core", "self")
    _no_extra(u, (*switches, "interval", "self_releases"), "update")
    for key in switches:
        setattr(s.update, key, _take(u, key, bool, "update", getattr(s.update, key)))
    s.update.interval = _choice(_take(u, "interval", str, "update", s.update.interval), INTERVALS,
                                "update.interval")
    s.update.self_releases = _url(_take(u, "self_releases", str, "update",
                                        s.update.self_releases), "update.self_releases")

    t = _take(d, "tools", dict, "", {})
    _no_extra(t, ("git_hosts",), "tools")
    s.tools.git_hosts = _strings(_take(t, "git_hosts", list, "tools", s.tools.git_hosts),
                                 "tools.git_hosts")
    for x in s.tools.git_hosts:
        if not _GIT_HOST.fullmatch(x):
            raise BadConfig(f"tools.git_hosts: '{x}' is not a host name or an http(s) URL")

    q = _take(d, "doctor", dict, "", {})
    keys = ("shell_url", "apt_url", "git_url", "ssh_host", "docker_image", "claude_url")
    _no_extra(q, keys, "doctor")
    for key in keys:
        value = _take(q, key, str, "doctor", getattr(s.doctor, key))
        if key.endswith("_url"):
            _url(value, f"doctor.{key}")
        if not _PLAIN_URL.fullmatch(value):
            raise BadConfig(f"doctor.{key} has characters that do not belong there")
        setattr(s.doctor, key, value)

    g = _take(d, "guard", dict, "", {})
    _no_extra(g, ("kill_switch", "allow_users", "allow_groups", "allow_programs", "direct_allow",
                  "block_forward", "forward_allow_from", "external_configs", "trial_seconds",
                  "wireguard"), "guard")
    gs = s.guard
    gs.kill_switch = _choice(_take(g, "kill_switch", str, "guard", gs.kill_switch), KILL_SWITCH,
                             "guard.kill_switch")
    for key in ("allow_users", "allow_groups", "allow_programs", "external_configs"):
        setattr(gs, key, _strings(_take(g, key, list, "guard", getattr(gs, key)), f"guard.{key}"))
    gs.direct_allow = _cidrs(_take(g, "direct_allow", list, "guard", gs.direct_allow),
                             "guard.direct_allow")
    gs.block_forward = _take(g, "block_forward", bool, "guard", gs.block_forward)
    gs.forward_allow_from = _strings(_take(g, "forward_allow_from", list, "guard",
                                           gs.forward_allow_from), "guard.forward_allow_from")
    for x in gs.forward_allow_from:     # written into the nft rules as a quoted name
        if not _IFNAME.fullmatch(x):
            raise BadConfig(f"guard.forward_allow_from: '{x}' is not an interface name (up to 15 "
                            "letters, digits, '_', '.', '-', and an optional '*' at the end)")
    gs.trial_seconds = _take(g, "trial_seconds", int, "guard", gs.trial_seconds)
    if not 30 <= gs.trial_seconds <= 3600:
        raise BadConfig("guard.trial_seconds must be from 30 to 3600")
    w = _take(g, "wireguard", dict, "guard", {})
    _no_extra(w, ("connections", "mark_base"), "guard.wireguard")
    gs.wireguard.connections = _strings(_take(w, "connections", list, "guard.wireguard", []),
                                        "guard.wireguard.connections")
    gs.wireguard.mark_base = _take(w, "mark_base", int, "guard.wireguard", 51820)
    if not 1 <= gs.wireguard.mark_base <= 0x7FFFFF00:
        raise BadConfig("guard.wireguard.mark_base is out of range")

    n = _take(d, "dns", dict, "", {})
    _no_extra(n, ("network_servers", "other", "doh", "resolver"), "dns")
    ds = s.dns
    ns = n.get("network_servers", "auto")
    if ns != "auto":
        if not isinstance(ns, list) or not ns:
            raise BadConfig('dns.network_servers must be "auto" or a list of addresses')
        ns = [_address(x, "dns.network_servers") for x in _strings(ns, "dns.network_servers")]
    ds.network_servers = ns
    ds.other = _choice(_take(n, "other", str, "dns", ds.other), OTHER_DNS, "dns.other")
    if "doh" in n:
        ds.doh = []
        for i, x in enumerate(_take(n, "doh", list, "dns", []), 1):
            if not isinstance(x, dict):
                raise BadConfig(f"dns.doh[{i}] must be a table with ip and name")
            _no_extra(x, ("ip", "name"), f"dns.doh[{i}]")
            ip = _address(_take(x, "ip", str, f"dns.doh[{i}]", ""), f"dns.doh[{i}].ip")
            name = _take(x, "name", str, f"dns.doh[{i}]", "")
            if not name:
                raise BadConfig(f"dns.doh[{i}].name is missing")
            ds.doh.append(DohServer(ip, name))
    ds.resolver = []
    names = set()
    for i, x in enumerate(_take(n, "resolver", list, "dns", []), 1):
        where = f"dns.resolver[{i}]"
        if not isinstance(x, dict):
            raise BadConfig(f"{where} must be a table")
        _no_extra(x, ("name", "servers", "when_connection"), where)
        name = _take(x, "name", str, where, "")
        if not re.fullmatch(r"[a-z0-9][a-z0-9_-]*", name) or name in ("network", "proxy"):
            raise BadConfig(f"{where}.name must be a short lower-case name, not network or proxy")
        if name in names:
            raise BadConfig(f"{where}: two resolvers are named {name}")
        names.add(name)
        servers = [_address(a, f"{where}.servers")
                   for a in _strings(_take(x, "servers", list, where, []), f"{where}.servers")]
        if not servers:
            raise BadConfig(f"{where}.servers is empty")
        when = _strings(_take(x, "when_connection", list, where, []), f"{where}.when_connection")
        ds.resolver.append(Resolver(name, servers, when))
    return s


def loads(text):
    try:
        return from_dict(tomllib.loads(text))
    except tomllib.TOMLDecodeError as e:
        raise BadConfig(f"config.toml is not valid TOML: {e}") from None


def load(path):
    """Settings from config.toml; defaults when the file does not exist."""
    try:
        with open(path, "rb") as f:
            data = f.read()
    except FileNotFoundError:
        return Settings()
    except PermissionError:
        raise BadConfig(f"can't read {path} (run as root)") from None
    return loads(data.decode("utf-8"))
