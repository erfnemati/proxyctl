"""The Windows firewall filters of a GuardPlan. Pure.

They go straight into the Windows Filtering Platform, in a sublayer of their own, so Windows
Firewall's rules and settings stay as they are. A filter has an action, a weight (the heaviest
that matches decides, inside our sublayer) and conditions: those on different things must all
match, of several on the same thing one is enough. Our block counts whatever other sublayers say;
our permit does not open what another firewall closes.

Filters see a connection when it is made (and the first packet of a UDP exchange), with the
account and the program behind it. Differences from nft.py that matter:

- Connections that are open when the filters change are looked at again. In "all" mode those may
  go on, so what was open stays open, and answers to incoming connections are not looked at.
- The filters are not persistent: a restart of Windows removes them.
- The addresses handed out for kill-list names are one filter each, added by win_wfp.close().
- What Windows forwards for virtual machines, WSL and containers does not pass these filters.
"""
import json

from proxyctl.guard.plan import PRIVATE4, PRIVATE6, split46

FILE = "wfp.json"
PERMIT, BLOCK = "permit", "block"
LOOPBACK, OPEN_BEFORE, ALLOWED, OPEN, CLOSED, REST = 15, 14, 13, 12, 5, 1       # weights
UDP, TCP, ICMP6 = 17, 6, 58
TIME_SERVICE = "S-1-5-19"        # Windows Time and the DHCP client run as LocalService


def _filter(name, version, action, weight, **conditions):
    return {"name": name, "ip": version, "action": action, "weight": weight, **conditions}


def both(name, action, weight, **conditions):
    return [_filter(name, v, action, weight, **conditions) for v in (4, 6)]


def nets(name, action, weight, items, **conditions):
    """One filter for the IPv4 and one for the IPv6 networks among the items."""
    return [_filter(name, v, action, weight, to=list(found), **conditions)
            for v, found in zip((4, 6), split46(items), strict=True) if found]


def render(p):
    out = both("loopback", PERMIT, LOOPBACK, loopback=True)
    sids = [*p.allow_uids, *p.allow_gids]
    if sids:
        out += both("allowed accounts", PERMIT, ALLOWED, accounts=sids)
    for path in p.allow_programs:
        out += both("allowed program", PERMIT, ALLOWED, program=path)
    if p.kill_switch == "domains":
        out += nets("kill list", BLOCK, CLOSED, p.killnet)
        return _text(p, out)

    out += both("open before", PERMIT, OPEN_BEFORE, open_before=True)
    out += nets("local networks", PERMIT, OPEN, [*PRIVATE4, *PRIVATE6])
    out += nets("direct_allow", PERMIT, OPEN, p.direct_allow)
    out += [_filter("ICMPv6", 6, PERMIT, OPEN, protocol=ICMP6),
            _filter("DHCP", 4, PERMIT, OPEN, protocol=UDP, from_port=68, port=67),
            _filter("DHCP", 6, PERMIT, OPEN, protocol=UDP, from_port=546, port=547)]
    if p.dns_uid is not None:
        # Link-local servers are open already, and a filter takes no "%12".
        servers = [a for a in p.dns_targets if "%" not in a]
        for protocol in (UDP, TCP):
            out += nets("guard's DNS", PERMIT, OPEN, servers, protocol=protocol, port=53,
                        accounts=[p.dns_uid])
    for sid in p.ntp_uids:
        out += both("time", PERMIT, OPEN, protocol=UDP, port=123, accounts=[sid])
    out += both("everything else", BLOCK, REST)
    return _text(p, out)


def _text(p, filters):
    return json.dumps({"version": 1, "kill_switch": p.kill_switch, "filters": filters},
                      indent=1) + "\n"


def load(text):
    """The filters of a rendered file; ValueError when it is not one of ours."""
    data = json.loads(text)
    if not isinstance(data, dict) or data.get("version") != 1 \
            or not isinstance(data.get("filters"), list) or not data["filters"]:
        raise ValueError("not a filter file")
    for f in data["filters"]:
        if f["ip"] not in (4, 6) or f["action"] not in (PERMIT, BLOCK) \
                or not isinstance(f["weight"], int):
            raise ValueError("not a filter")
    return data["filters"]
