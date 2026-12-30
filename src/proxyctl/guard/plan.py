"""The guard plan: what the firewall and the DNS must do, as plain data. Pure: no file or
system access.

Two halves go in:

- the *policy* (`inputs_from(settings, state)`): the guard and DNS settings, the DNS rules and
  the kill list, as a JSON-able dict. Its digest tells whether the rules changed; the policy
  that was last kept is stored as is, so a trial can go back to it and the machine can boot
  with it even when config.toml no longer reads.
- the *environment* (`Env`): what the machine looks like now (the network's DNS servers, the
  VPN connections that are up, user and group ids, the proxy servers' names, geosite lists).

`build(policy, env)` gives a `GuardPlan`; the renderers turn that into files.

DNS precedence, most important first: the proxy servers' own names (always the network's DNS,
or the proxy could never start), the kill list (DoH through the proxy; its addresses go into
the kill set), then the DNS rules. dnsmasq picks the most specific name, so a rule for a name
under a kill-list name would win there; such rules are dropped and reported instead.
"""
import hashlib
import ipaddress
import json
from dataclasses import dataclass, field

from proxyctl import match

POLICY_VERSION = 1
TABLE = "proxyctl"
DOH_PORT = 5300                       # dnscrypt-proxy on 127.0.0.1
DOH = f"127.0.0.1#{DOH_PORT}"         # dnsmasq's way of writing it
PRIVATE4 = ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16",
            "224.0.0.0/4", "255.255.255.255")
PRIVATE6 = ("fc00::/7", "fe80::/10", "ff00::/8")


class PlanError(ValueError):
    """The guard cannot be built from these settings. Safe to print."""


# ---------- the policy ----------

def inputs_from(settings, state):
    """The guard policy from config.toml and state.json, as a JSON-able dict."""
    g, d = settings.guard, settings.dns
    users = list(g.allow_users)
    if settings.managed and settings.core.user not in users:
        users.insert(0, settings.core.user)
    ns = d.network_servers
    return {
        "version": POLICY_VERSION,
        "kill_switch": g.kill_switch,
        "allow_users": users,
        "allow_groups": list(g.allow_groups),
        "direct_allow": list(g.direct_allow),
        "block_forward": bool(g.block_forward),
        # Only when set, so the digest of a policy kept before this key existed stays the same.
        **({"forward_allow_from": list(g.forward_allow_from)} if g.forward_allow_from else {}),
        **({"allow_programs": list(g.allow_programs)} if g.allow_programs else {}),
        "external_configs": list(g.external_configs),
        "wireguard": {"connections": list(g.wireguard.connections),
                      "mark_base": g.wireguard.mark_base},
        "proxy": {"address": settings.proxy.address, "port": settings.proxy.port},
        "dns": {
            "network_servers": ns if ns == "auto" else list(ns),
            "other": d.other,
            "doh": [{"ip": x.ip, "name": x.name} for x in d.doh],
            "resolver": [{"name": r.name, "servers": list(r.servers),
                          "when_connection": list(r.when_connection)} for r in d.resolver],
        },
        "rules": [r.to_dict() for r in state.dns],
        "kill": list(state.kill),
    }


def digest(policy):
    text = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(text.encode()).hexdigest()[:16]


def check_policy(policy):
    """Raise PlanError if a stored policy is not one this version can use."""
    if not isinstance(policy, dict) or policy.get("version") != POLICY_VERSION:
        raise PlanError("the stored guard rules are from another proxyctl version")
    for key in ("kill_switch", "allow_users", "allow_groups", "dns", "rules", "kill", "proxy"):
        if key not in policy:
            raise PlanError(f"the stored guard rules have no '{key}'")


def geosite_needed(policy):
    """[(source or None, category)] the DNS rules and the kill list name."""
    out = []
    for texts in [r["match"] for r in policy["rules"]] + [policy["kill"]]:
        for t in texts:
            m = match.parse(t)
            if m.kind == match.GEOSITE and (m.source, m.value) not in out:
                out.append((m.source, m.value))
    return out


# ---------- the environment ----------

@dataclass
class Env:
    network_servers: list = field(default_factory=list)   # what "auto" found
    active_connections: list = field(default_factory=list)
    uids: dict = field(default_factory=dict)       # user name -> uid, for the ones that exist
    gids: dict = field(default_factory=dict)       # group name -> gid
    programs: list = field(default_factory=list)   # files of the allowed programs (Windows)
    dns_user: str | None = "dnsmasq"               # the user dnsmasq drops to
    dns_uid: int | None = None
    ntp_uids: list = field(default_factory=list)   # time services' users that exist
    ntp_root: bool = False                         # one of them sends from sockets root opened
    bootstrap: list = field(default_factory=list)  # proxy servers' and WireGuard peers' names
    geosite: dict = field(default_factory=dict)    # (source, category) -> [(type, value)]
    ipv6_lo: bool = True
    notes: list = field(default_factory=list)      # what reading the machine had to say


# ---------- the plan ----------

@dataclass
class Entry:
    """Names that one upstream answers. `why` says where the entry came from."""
    domain: str
    upstreams: list
    why: str
    kill: bool = False


@dataclass
class GuardPlan:
    kill_switch: str
    table: str = TABLE
    allow_uids: list = field(default_factory=list)
    allow_gids: list = field(default_factory=list)
    allow_programs: list = field(default_factory=list)
    dns_user: str | None = None
    dns_uid: int | None = None
    ntp_uids: list = field(default_factory=list)
    ntp_root: bool = False
    marks: list = field(default_factory=list)
    dns_targets: list = field(default_factory=list)
    killnet: list = field(default_factory=list)
    direct_allow: list = field(default_factory=list)
    block_forward: bool = True
    forward_allow_from: list = field(default_factory=list)   # interfaces guard leaves alone
    listen6: bool = True
    entries: list = field(default_factory=list)      # main dnsmasq file
    geosite_entries: list = field(default_factory=list)   # the long lists, in their own file
    default: list = field(default_factory=list)      # upstreams for every other name
    default_why: str = ""
    doh: list = field(default_factory=list)          # [(ip, tls name)]
    proxy: str = "127.0.0.1:10808"
    network: list = field(default_factory=list)
    notes: list = field(default_factory=list)

    def all_entries(self):
        return self.entries + self.geosite_entries

    def which(self, name):
        """(entry or None, upstreams, why) for a name: the most specific entry wins."""
        name = name.lower().rstrip(".")
        found = {}
        for e in self.all_entries():
            found.setdefault(e.domain, e)
        labels = name.split(".")
        for i in range(len(labels)):
            e = found.get(".".join(labels[i:]))
            if e:
                return e, e.upstreams, e.why
        return None, self.default, self.default_why


def _is_ip(text):
    try:
        ipaddress.ip_address(text)
        return True
    except ValueError:
        return False


def split46(items):
    """(IPv4 items, IPv6 items) of addresses and CIDRs."""
    v4, v6 = [], []
    for x in items:
        (v6 if ":" in x else v4).append(x)
    return v4, v6


def under(name, domains):
    """The domain in `domains` that `name` equals or is under, or None."""
    labels = name.split(".")
    for i in range(len(labels)):
        d = ".".join(labels[i:])
        if d in domains:
            return d
    return None


def _names_of(texts, env, notes, what):
    """([(name, from_geosite)], cidrs) of a list of DNS or kill matchers. Plain names come
    first; geosite categories are expanded into their domain and full entries, and the rest of
    a category is counted."""
    plain, geo_names, cidrs = [], [], []
    for t in texts:
        m = match.parse(t)
        if m.kind in (match.DOMAIN, match.FULL):
            plain.append((m.value, False))
        elif m.kind == match.CIDR:
            cidrs.append(m.value)
        elif m.kind == match.GEOSITE:
            items = env.geosite.get((m.source, m.value))
            if items is None:
                notes.append(f"{what}: {t} skipped (no such geosite list here)")
                continue
            other = 0
            for typ, value in items:
                if typ in ("domain", "full") and value:
                    geo_names.append((value.lower().strip("."), True))
                else:
                    other += 1
            if other:
                notes.append(f"{what}: {t}: {other} keyword/regexp entries can't be DNS rules")
    return plain + geo_names, cidrs


def build(policy, env):
    """A GuardPlan from a policy (inputs_from) and the environment."""
    check_policy(policy)
    notes = list(env.notes)
    dns = policy["dns"]
    ks = policy["kill_switch"]
    if ks not in ("domains", "all"):
        raise PlanError("kill_switch must be domains or all")

    network = dns["network_servers"] if dns["network_servers"] != "auto" else env.network_servers
    network = list(dict.fromkeys(a for a in network if _is_ip(a)))
    if not network:
        notes.append("the network's DNS servers are unknown; names meant for it go through "
                     "the proxy instead (set dns.network_servers)")

    active = set(env.active_connections)
    resolvers, resolver_up = {}, {}
    for r in dns["resolver"]:
        resolvers[r["name"]] = r["servers"]
        wanted = set(r["when_connection"])
        resolver_up[r["name"]] = not wanted or bool(active & wanted)

    p = GuardPlan(kill_switch=ks, block_forward=policy["block_forward"], listen6=env.ipv6_lo,
                  proxy=f"{policy['proxy']['address']}:{policy['proxy']['port']}",
                  network=network)
    if ":" in policy["proxy"]["address"]:
        p.proxy = f"[{policy['proxy']['address']}]:{policy['proxy']['port']}"
    p.doh = [(x["ip"], x["name"]) for x in dns["doh"]]
    if not p.doh:
        raise PlanError("dns.doh is empty: names that go through the proxy would never resolve")
    net_or_doh = network or [DOH]
    net_why = "the network's DNS" if network else "DoH through the proxy (no network DNS known)"

    # users and groups
    for u in policy["allow_users"]:
        if u in env.uids:
            p.allow_uids.append(env.uids[u])
        else:
            notes.append(f"allowed user {u} does not exist")
    for g in policy["allow_groups"]:
        if g in env.gids:
            p.allow_gids.append(env.gids[g])
        else:
            notes.append(f"allowed group {g} does not exist")
    p.allow_uids = sorted(set(p.allow_uids))
    p.allow_gids = sorted(set(p.allow_gids))
    p.allow_programs = list(env.programs)
    nobody = not p.allow_uids and not p.allow_gids and not p.allow_programs
    if ks == "all" and nobody:
        raise PlanError('kill_switch = "all" with no allowed user or group that exists: not even '
                        "the proxy could reach the internet (set guard.allow_users or "
                        "guard.allow_groups)")
    if nobody:
        notes.append("no allowed user or group exists: the kill-list addresses are closed to the "
                     "proxy too")
    p.dns_user, p.dns_uid = env.dns_user, env.dns_uid
    p.ntp_uids, p.ntp_root = list(env.ntp_uids), env.ntp_root
    wg = policy["wireguard"]
    p.marks = [wg["mark_base"] + i for i in range(1, len(wg["connections"]) + 1)]
    p.direct_allow = list(policy["direct_allow"])
    p.forward_allow_from = list(policy.get("forward_allow_from") or [])

    # the names
    seen = {}

    def add(domain, ups, why, kill=False, geosite=False):
        if domain in seen:
            return False
        e = Entry(domain, list(ups), why, kill)
        seen[domain] = e
        (p.geosite_entries if geosite else p.entries).append(e)
        return True

    for name in env.bootstrap:
        name = name.lower().rstrip(".")
        if name and not _is_ip(name):
            add(name, net_or_doh, "a proxy server's name: " + net_why)

    kill_names, p.killnet = _names_of(policy["kill"], env, notes, "kill list")
    kill_set = set()
    for name, geo in kill_names:
        if name in seen:
            if not seen[name].kill:
                notes.append(f"kill list: {name} is a proxy server's name, so it stays on "
                             f"{net_why}")
            continue
        add(name, [DOH], "kill list: DoH through the proxy; its addresses are closed",
            kill=True, geosite=geo)
        kill_set.add(name)

    dropped = 0
    for i, rule in enumerate(policy["rules"], 1):
        via = rule["via"]
        if via == "network":
            ups, why = net_or_doh, f"rule {i}: {net_why}"
        elif via == "proxy":
            ups, why = [DOH], f"rule {i}: DoH through the proxy"
        elif via in resolvers:
            if resolver_up[via]:
                ups, why = resolvers[via], f"rule {i}: resolver {via}"
            else:
                ups, why = net_or_doh, f"rule {i}: resolver {via} is not up, so {net_why}"
        else:
            notes.append(f"DNS rule {i}: no resolver named {via} in config.toml; skipped")
            continue
        names, _ = _names_of(rule["match"], env, notes, f"DNS rule {i}")
        for name, geo in names:
            if under(name, kill_set):
                dropped += 1
                continue
            add(name, ups, why, geosite=geo)
    if dropped:
        notes.append(f"{dropped} DNS rule names are on or under the kill list, which wins")

    other = dns["other"]
    if other == "auto":
        other = "proxy" if ks == "all" else "network"
    if other == "network" and network:
        p.default, p.default_why = network, "every other name: the network's DNS"
    else:
        p.default, p.default_why = [DOH], "every other name: DoH through the proxy"

    targets = list(network)
    for name, servers in resolvers.items():
        if resolver_up[name]:
            targets += [s for s in servers if _is_ip(s)]
    p.dns_targets = list(dict.fromkeys(targets))
    p.notes = list(dict.fromkeys(notes))
    return p
