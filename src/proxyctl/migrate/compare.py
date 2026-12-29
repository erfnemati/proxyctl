"""What the new renderers write against what the old scripts wrote, by meaning.

Each function returns (known, unknown): lists of short texts. `known` differences are on the
list the plan allows (the table's name, the log prefix, the core's user, file paths, comments,
one kill name per line, CIDRs written out, direct_allow also for forwarded traffic, and in
"all" mode forwarded traffic held from every interface, not only docker* and br-*, and time
requests of chrony and ntpsec let out, and outbound settings written flat instead of as
`vnext`/`servers` lists); any `unknown` difference stops `migrate run`. No text
here holds a server address, key or password: the core config is compared by JSON path only, and
DNS names that are proxy servers are counted, not named.
"""
import ipaddress
import re
from collections import Counter

from proxyctl.cores import xray

LIMIT = 12   # differences listed per file; the rest are counted


def _cut(items):
    if len(items) <= LIMIT:
        return items
    return items[:LIMIT] + [f"... and {len(items) - LIMIT} more"]


# ---------- the core config ----------

def _paths(a, b, here, out):
    if type(a) is not type(b):
        out.append(here or "/")
    elif isinstance(a, dict):
        for k in list(a) + [k for k in b if k not in a]:
            if k not in a or k not in b:
                out.append(f"{here}/{k}")
            else:
                _paths(a[k], b[k], f"{here}/{k}", out)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append(f"{here} (length)")
        for i, (x, y) in enumerate(zip(a, b, strict=False)):
            _paths(x, y, f"{here}/{i}", out)
    elif a != b:
        out.append(here or "/")


def _flat_outbounds(cfg):
    """A core config with its outbound settings written one way: the old script nested the
    server in `vnext` or `servers`."""
    obs = cfg.get("outbounds") if isinstance(cfg, dict) else None
    if not isinstance(obs, list):
        return cfg
    return dict(cfg, outbounds=[xray.flat(o) if isinstance(o, dict) else o for o in obs])


def core_config(old, new):
    """The old core config.json against the new one: JSON paths that differ."""
    if old is None:
        return ["the old core config is missing; nothing to compare"], []
    out = []
    _paths(_flat_outbounds(old), _flat_outbounds(new), "", out)
    return [], _cut([f"core config: {p} differs" for p in out])


# ---------- nft ----------

def _element(x, uid_map):
    x = x.strip()
    if x in uid_map:
        return uid_map[x]
    try:
        n = ipaddress.ip_network(x, strict=False)
    except ValueError:
        return x
    return str(n.network_address) if n.prefixlen == n.max_prefixlen else str(n)


def nft_lines(text, table, prefix, uid_map=None):
    """Counter of the ruleset's lines with the table name, log prefix and the core user's uid
    made neutral, set elements sorted and written one way."""
    uid_map = uid_map or {}
    out = Counter()
    for line in (text or "").splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        line = re.sub(rf"\binet {re.escape(table)}\b", "inet T", line)
        line = line.replace(f'log prefix "{prefix}"', 'log prefix "P"')

        def sort_set(m):
            items = sorted({_element(x, uid_map) for x in m.group(1).split(",")})
            return "{ " + ", ".join(items) + " }"
        if "{" in line and " type " not in line:
            line = re.sub(r"\{([^{}]*)\}", sort_set, line)
        m = re.match(r"(.* meta skuid )(\d+)( .*)", line)
        if m and m.group(2) in uid_map:
            line = m.group(1) + uid_map[m.group(2)] + m.group(3)
        out[line] += 1
    return out


def ruleset(old_text, new_text, old_table, old_prefix, new_table, new_prefix, uid_map,
            direct_allow=()):
    """The old ruleset against the new one. `uid_map` maps the old core user's uid to the new
    one's (both as text)."""
    a = nft_lines(old_text, old_table, old_prefix, uid_map)
    b = nft_lines(new_text, new_table, new_prefix)
    allow = {_element(x, {}) for x in direct_allow}
    known = [f"firewall: table inet {old_table} -> inet {new_table}, log prefix "
             f'"{old_prefix}" -> "{new_prefix}"']
    if uid_map:
        known.append("firewall: the core's user is the new one")
    unknown = []
    # "all" mode: the old rules held forwarded traffic only from docker* and br-*; the new
    # ones hold it from every interface (VMs on virbr0 and other bridges too).
    old_fwd = {'add rule inet T forward iifname "docker*" jump block',
               'add rule inet T forward iifname "br-*" jump block'}
    new_fwd = "add rule inet T forward jump block"
    if (all(a[x] and not b[x] for x in old_fwd) and b[new_fwd] and not a[new_fwd]):
        known.append("firewall: forwarded traffic is held from every interface, not only "
                     "docker* and br-* (virtual machines too)")
        for x in old_fwd:
            del a[x]
        del b[new_fwd]
    for line in sorted(set(a) | set(b)):
        if a[line] == b[line]:
            continue
        m = re.fullmatch(r"add rule inet T forward ip6? daddr \{ (.*) \} accept", line)
        if m and not a[line] and set(m.group(1).split(", ")) <= allow:
            known.append("firewall: guard.direct_allow also lets forwarded traffic out")
            continue
        if not a[line] and re.fullmatch(r"add rule inet T output meta skuid \d+ (udp sport 123 )?"
                                        r"udp dport 123 accept", line):
            known.append("firewall: chrony and ntpsec may set the clock directly, like "
                         "systemd-timesyncd")
            continue
        unknown.append(("only in the new rules: " if b[line] > a[line] else
                        "only in the old rules: ") + _redact_nft(line))
    return list(dict.fromkeys(known)), _cut(unknown)


def _redact_nft(line):
    return re.sub(r"\{ [^{}]* \}", "{ ... }", line)


# ---------- dnsmasq ----------

INCLUDES = ("servers-file=", "conf-file=")


def dnsmasq_parse(*texts, table="proxyctl"):
    """(options, {domain: upstreams}, default upstreams, {domain: nftset target})."""
    opts, servers, default, sets = Counter(), {}, set(), {}
    for text in texts:
        for line in (text or "").splitlines():
            line = line.strip()
            if not line or line.startswith("#") or line.startswith(INCLUDES):
                continue
            if line.startswith("server="):
                v = line[len("server="):]
                if v.startswith("/"):
                    parts = v[1:].split("/")
                    up = parts[-1]
                    for d in parts[:-1]:
                        if d:
                            servers.setdefault(d.lower(), set()).add(up)
                else:
                    default.add(v)
            elif line.startswith("nftset=/"):
                parts = line[len("nftset=/"):].split("/")
                target = parts[-1].replace(f"#inet#{table}#", "#inet#T#")
                for d in parts[:-1]:
                    if d:
                        sets[d.lower()] = target
            else:
                opts[line] += 1
    return opts, servers, default, sets


def _effective(name, table, default):
    """What dnsmasq does for `name`: the most specific entry of it or a parent, else default."""
    parts = name.split(".")
    for i in range(len(parts)):
        hit = table.get(".".join(parts[i:]))
        if hit is not None:
            return hit
    return default


def dnsmasq(old_texts, new_texts, old_table, new_table, private_names=(), resolver_names=(),
            network=()):
    """The old dnsmasq files against the new ones, by which server answers each name.
    `resolver_names`: names of resolvers that are down now; the new code sends them to the
    network's DNS (`network`), the old one like names without a rule (a known difference)."""
    oo, os_, od, ok = dnsmasq_parse(*old_texts, table=old_table)
    no, ns, nd, nk = dnsmasq_parse(*new_texts, table=new_table)
    known, unknown = ["DNS: file paths, comments and one kill name per line"], []
    private = {n.lower() for n in private_names}
    down = {n.lower() for n in resolver_names}
    for line in sorted(set(oo) | set(no)):
        if oo[line] != no[line]:
            unknown.append(f"DNS option only in the {'new' if no[line] > oo[line] else 'old'} "
                           f"config: {line.split('=')[0]}")
    hidden = 0
    for d in sorted(set(os_) | set(ns)):
        a, b = _effective(d, os_, od), _effective(d, ns, nd)
        if a == b:
            continue
        if d in down and d not in os_ and b == set(network):
            known.append("DNS: names of a resolver whose connection is down go to the network's "
                         "DNS (before: like names without a rule)")
        elif d in private:
            hidden += 1
        else:
            unknown.append(f"DNS: names under {d} go to other servers")
    if hidden:
        unknown.append(f"DNS: {hidden} proxy server name(s) go to other servers")
    if od != nd:
        unknown.append("DNS: names without a rule go to other servers")
    for d in sorted(set(ok) | set(nk)):
        if _effective(d, ok, None) != _effective(d, nk, None):
            unknown.append(f"DNS: kill list differs for {d}")
    return list(dict.fromkeys(known)), _cut(unknown)


# ---------- dnscrypt-proxy ----------

def dnscrypt(old_text, new_text):
    def lines(t):
        return Counter(x.strip() for x in (t or "").splitlines()
                       if x.strip() and not x.strip().startswith("#"))
    a, b = lines(old_text), lines(new_text)
    unknown = []
    for line in sorted(set(a) | set(b)):
        if a[line] != b[line]:
            key = line.split("=")[0].strip()
            unknown.append(f"DoH config: {key} differs")
    return ["DoH config: comments"], _cut(list(dict.fromkeys(unknown)))
