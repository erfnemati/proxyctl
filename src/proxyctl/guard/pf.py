"""The pf rules of a GuardPlan, for macOS. Pure.

They go into an anchor of their own, `com.apple/proxyctl`. The rules macOS starts with have the
line `anchor "com.apple/*"`, so the anchor is used without changing the main rules or
/etc/pf.conf, and removing it touches nothing else.

Differences from nft.py that matter:

- pf has no "established" to ask for without having seen the start of a connection. So in "all"
  mode only the first packet of a TCP connection is blocked and later ones pass: what was open
  stays open, and answers to incoming connections (ssh) get out.
- No rule keeps a state, so nothing of them is left when the rules are gone.
- The table `kill` holds the addresses handed out for kill-list names. It is named without
  addresses, so loading the rules again keeps what is in it.
- Forwarded packets have no user, so no rule lets them out: they are held like everything else.
"""
from proxyctl.guard.plan import PRIVATE4, PRIVATE6

FILE = "pf.conf"
ANCHOR = "com.apple/proxyctl"
KILL = "kill"
LOOPBACK = ("127.0.0.0/8", "::1")


def _table(name, items):
    return f"table <{name}> persist {{ {' '.join(items)} }}"


def _allowed(p, to):
    """The rules that let the allowed users and groups reach `to`."""
    out = []
    for word, ids in (("user", p.allow_uids), ("group", p.allow_gids)):
        for i in ids:
            out += [f"pass out quick on ! lo0 proto tcp from any to {to} {word} {i} "
                    "flags any no state",
                    f"pass out quick on ! lo0 proto udp from any to {to} {word} {i} no state"]
    return out


def render(p):
    out = ["# Written by proxyctl guard; generated from config.toml and state.json."]
    if p.kill_switch == "domains":
        out += [f"table <{KILL}> persist", _table("killnet", p.killnet)]
        for t in (f"<{KILL}>", "<killnet>"):
            out += _allowed(p, t)
        out += [f"block return out quick on ! lo0 from any to {t}"
                for t in (f"<{KILL}>", "<killnet>")]
        return "\n".join(out) + "\n"

    # Link-local servers are open already, and pf's tables take no "%en0".
    servers = [a for a in p.dns_targets if "%" not in a]
    out += [f"table <{KILL}> persist",
            _table("open", [*LOOPBACK, *PRIVATE4, *PRIVATE6, *p.direct_allow]),
            _table("dns", servers)]
    to = "! <open>"
    out += _allowed(p, to)
    if p.dns_uid is not None:
        out += [f"pass out quick on ! lo0 proto udp from any to <dns> port 53 user {p.dns_uid} "
                "no state",
                f"pass out quick on ! lo0 proto tcp from any to <dns> port 53 user {p.dns_uid} "
                "flags any no state"]
    out += [f"pass out quick on ! lo0 proto udp from any to {to} port 123 user {uid} no state"
            for uid in p.ntp_uids]
    out += [f"block return out quick on ! lo0 proto tcp from any to {to} flags S/SA",
            f"pass out quick on ! lo0 proto tcp from any to {to} flags any no state",
            "pass out quick on ! lo0 inet6 proto icmp6 all no state",
            f"block return out quick on ! lo0 from any to {to}"]
    return "\n".join(out) + "\n"
