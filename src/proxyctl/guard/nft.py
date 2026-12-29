"""The nftables ruleset of a GuardPlan. Pure.

One table, `inet proxyctl`, changed in place and never deleted while guard is on: the sets
kill4/kill6 hold the addresses dnsmasq has handed out for kill-list names, and emptying them
while dnsmasq still has those names cached would let the addresses through. Everything else is
flushed and written again on each apply. Only `output` and `forward` are filtered, never
`input`, and in "all" mode established connections pass first, so ssh sessions survive.

Forwarded traffic (containers, virtual machines, anything this machine routes) is held to the
same rules as the machine's own when `block_forward` is on: in "domains" mode the kill list, in
"all" mode every new connection to an address outside the private ranges and `direct_allow`,
whatever interface it comes in on. Traffic coming in on an interface in `forward_allow_from`
(a VPN server's or a shared connection's) is left alone.
"""
from proxyctl.guard.plan import PRIVATE4, PRIVATE6, split46

LOG_PREFIX = "proxyctl-block: "


def _set(items):
    return "{ " + ", ".join(str(x) for x in items) + " }"


def render(p):
    t = f"inet {p.table}"
    d4, d6 = split46(p.dns_targets)
    k4, k6 = split46(p.killnet)
    a4, a6 = split46(p.direct_allow)
    out = [
        "# Written by proxyctl guard; generated from config.toml and state.json.",
        f"add table {t}",
    ]
    for name, typ in (("dns4", "ipv4"), ("dns6", "ipv6"), ("killnet4", "ipv4"),
                      ("killnet6", "ipv6")):
        out.append(f"add set {t} {name} {{ type {typ}_addr; flags interval; }}")
    out += [
        f"add set {t} kill4 {{ type ipv4_addr; }}",
        f"add set {t} kill6 {{ type ipv6_addr; }}",
        f"add chain {t} block",
        f"add chain {t} output {{ type filter hook output priority filter; policy accept; }}",
        f"add chain {t} forward {{ type filter hook forward priority filter; policy accept; }}",
    ]
    out += [f"flush chain {t} {c}" for c in ("block", "output", "forward")]
    out += [f"flush set {t} {s}" for s in ("dns4", "dns6", "killnet4", "killnet6")]
    for name, items in (("dns4", d4), ("dns6", d6), ("killnet4", k4), ("killnet6", k6)):
        if items:
            out.append(f"add element {t} {name} {_set(items)}")
    out += [
        f'add rule {t} block limit rate 10/minute log prefix "{LOG_PREFIX}" level info',
        f"add rule {t} block reject with icmpx type admin-prohibited",
        f"add rule {t} output oif lo accept",
    ]

    def allowed():
        r = []
        if p.allow_uids:
            r.append(f"add rule {t} output meta skuid {_set(p.allow_uids)} accept")
        if p.allow_gids:
            r.append(f"add rule {t} output meta skgid {_set(p.allow_gids)} accept")
        return r

    def forward_pass():
        return [f'add rule {t} forward iifname "{name}" accept'
                for name in p.forward_allow_from] if p.block_forward else []

    if p.kill_switch == "domains":
        out += allowed()
        out += forward_pass()
        for m in ("ip daddr @kill4", "ip daddr @killnet4", "ip6 daddr @kill6",
                  "ip6 daddr @killnet6"):
            out.append(f"add rule {t} output {m} jump block")
            if p.block_forward:
                out.append(f"add rule {t} forward {m} jump block")
        return "\n".join(out) + "\n"

    out.append(f"add rule {t} output ct state established,related accept")
    if p.marks:
        out.append(f"add rule {t} output meta mark {_set(p.marks)} accept")
    out += [
        f"add rule {t} output ip daddr {_set(PRIVATE4)} accept",
        f"add rule {t} output ip6 daddr {_set(PRIVATE6)} accept",
        f"add rule {t} output meta l4proto ipv6-icmp accept",
        f"add rule {t} output udp sport 68 udp dport 67 accept",
    ]
    out += allowed()
    if p.dns_uid is not None:
        out += [f"add rule {t} output meta skuid {p.dns_uid} ip daddr @dns4 "
                "meta l4proto { tcp, udp } th dport 53 accept",
                f"add rule {t} output meta skuid {p.dns_uid} ip6 daddr @dns6 "
                "meta l4proto { tcp, udp } th dport 53 accept"]
    for uid in p.ntp_uids:
        out.append(f"add rule {t} output meta skuid {uid} udp dport 123 accept")
    if p.ntp_root:
        out.append(f"add rule {t} output meta skuid 0 udp sport 123 udp dport 123 accept")
    if a4:
        out.append(f"add rule {t} output ip daddr {_set(a4)} accept")
    if a6:
        out.append(f"add rule {t} output ip6 daddr {_set(a6)} accept")
    out.append(f"add rule {t} output jump block")
    if p.block_forward:
        out.append(f"add rule {t} forward ct state established,related accept")
        out += forward_pass()
        out += [
            f"add rule {t} forward ip daddr {_set(PRIVATE4)} accept",
            f"add rule {t} forward ip6 daddr {_set(PRIVATE6)} accept",
        ]
        if a4:
            out.append(f"add rule {t} forward ip daddr {_set(a4)} accept")
        if a6:
            out.append(f"add rule {t} forward ip6 daddr {_set(a6)} accept")
        out.append(f"add rule {t} forward jump block")
    return "\n".join(out) + "\n"
