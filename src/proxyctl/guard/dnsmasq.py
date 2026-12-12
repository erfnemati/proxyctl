"""dnsmasq's configuration from a GuardPlan. Pure.

Two files: the main one, and one with the long lists that come from geosite categories (often
thousands of names), so the main file stays short enough to read. dnsmasq picks the most
specific name, so the order of `server=` lines does not matter. For kill-list names, dnsmasq
puts every address it hands out into the nftables sets kill4 and kill6.
"""
MAIN = "dnsmasq.conf"
LISTS = "dnsmasq-lists.conf"


def _server(e):
    return [f"server=/{e.domain}/{u}" for u in e.upstreams]


def _nftset(e, table):
    return f"nftset=/{e.domain}/4#inet#{table}#kill4,6#inet#{table}#kill6"


def _lines(entries, table):
    out = []
    for e in entries:
        out += _server(e)
        if e.kill:
            out.append(_nftset(e, table))
    return out


def render(p, lists_path):
    """(main file text, lists file text). `lists_path` is where the second file will be."""
    out = [
        "# Written by proxyctl guard; generated from config.toml and state.json.",
        "port=53",
        "listen-address=127.0.0.1",
    ]
    if p.listen6:
        out.append("listen-address=::1")
    # dnsmasq runs as its own user (the unit's User=), with the capabilities for port 53 and
    # the kill sets, so it has no user to change to.
    out += ["bind-interfaces", "no-resolv", "no-poll", "no-hosts", "pid-file="]
    out += ["domain-needed", "cache-size=4096", "edns-packet-max=1232", "log-facility=-",
            f"conf-file={lists_path}"]
    out += _lines(p.entries, p.table)
    out += [f"server={u}" for u in p.default]
    lists = [f"# Written by proxyctl guard: {len(p.geosite_entries)} names from geosite lists."]
    lists += _lines(p.geosite_entries, p.table)
    return "\n".join(out) + "\n", "\n".join(lists) + "\n"
