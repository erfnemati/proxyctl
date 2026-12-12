"""The working half of the guard stand-in (see `netguard` next to this file), for tests only.

It writes the earlier guard script's files in their format (table `inet netguard`, dnsmasq with
one combined kill line and a `servers-file`, dnscrypt-proxy with stamps) and runs its commands:
on, off, disable, keep, boot, refresh, render, status. Settings come from the environment, as
the wrapper exports them after sourcing the config. Without NetworkManager (as in the test
containers), the network's DNS comes from IRAN_DNS or resolv.conf.orig.
"""
import base64
import grp
import json
import os
import pwd
import re
import struct
import subprocess
import sys

E = os.environ
LIB, RUN = E.get("LIB", "/var/lib/netguard"), E.get("RUN", "/run/netguard")
TABLE = "netguard"
DOH = "127.0.0.1#5300"
PRIV4 = ("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 169.254.0.0/16, "
         "224.0.0.0/4, 255.255.255.255")
PRIV6 = "fc00::/7, fe80::/10, ff00::/8"


def words(name):
    return [w for w in re.split(r"\s+", E.get(name, "")) if w]


def read(path):
    try:
        with open(path) as f:
            return f.read()
    except OSError:
        return None


def is_ip(x):
    return bool(re.fullmatch(r"[0-9.]+", x)) or ":" in x


def network_dns():
    if E.get("IRAN_DNS", "auto") != "auto":
        return [x for x in re.split(r"[\s,]+", E["IRAN_DNS"]) if x]
    text = read(os.path.join(LIB, "resolv.conf.orig")) or ""
    return [ln.split()[1] for ln in text.splitlines()
            if ln.split()[:1] == ["nameserver"] and len(ln.split()) > 1]


def internal_rules():
    return []      # no NetworkManager here: no VPN connection is ever up


def bootstrap_names():
    out = []
    for path in words("PROXY_CONFIGS"):
        try:
            cfg = json.loads(read(path) or "")
        except ValueError:
            continue
        for o in cfg.get("outbounds") or []:
            st = o.get("settings") or {}
            for x in (st.get("vnext") or []) + (st.get("servers") or []):
                if x.get("address"):
                    out.append(x["address"])
            if st.get("address"):
                out.append(st["address"])
    return out


def other_via_doh():
    o = E.get("OTHER_DNS", "")
    if o:
        return o == "doh"
    return E.get("KILL_SWITCH") == "all"


# ----- geosite.dat (protobuf) -----

def _varint(buf, i):
    shift = out = 0
    while True:
        b = buf[i]
        i += 1
        out |= (b & 0x7F) << shift
        if b < 0x80:
            return out, i
        shift += 7


def _fields(buf):
    i = 0
    while i < len(buf):
        key, i = _varint(buf, i)
        num, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(buf, i)
        elif wt == 2:
            n, i = _varint(buf, i)
            v, i = buf[i:i + n], i + n
        elif wt == 1:
            v, i = buf[i:i + 8], i + 8
        else:
            v, i = buf[i:i + 4], i + 4
        yield num, v


def geosite_domains():
    want = {c.upper() for c in words("DIRECT_GEOSITE")}
    path = E.get("GEOSITE_FILE", "")
    if not want or not os.path.isfile(path):
        return []
    with open(path, "rb") as f:
        data = f.read()
    seen = []
    for num, entry in _fields(data):
        if num != 1:
            continue
        code, doms = None, []
        for f, v in _fields(entry):
            if f == 1:
                code = v.decode().upper()
            elif f == 2:
                t, val = 0, b""
                for g, w in _fields(v):
                    if g == 1:
                        t = w
                    elif g == 2:
                        val = w
                if t in (2, 3):
                    doms.append(val.decode().lower().strip("."))
        if code in want:
            for d in doms:
                if re.fullmatch(r"[a-z0-9-]+(\.[a-z0-9-]+)+", d) and d not in seen:
                    seen.append(d)
    return seen


# ----- the files -----

def stamp(ip, host):
    def lp(s):
        return bytes([len(s)]) + s.encode()
    raw = b"\x02" + struct.pack("<Q", 0) + lp(ip) + b"\x00" + lp(host) + lp("/dns-query")
    return "sdns://" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def doh_config():
    servers = [e.split("=", 1) for e in words("REMOTE_DNS")]
    head = f"""# Written by the guard stand-in.
listen_addresses = ['127.0.0.1:5300']
max_clients = 512
ipv4_servers = true
ipv6_servers = false
dnscrypt_servers = false
doh_servers = true
require_dnssec = false
require_nolog = false
require_nofilter = false
force_tcp = false
proxy = 'socks5://{E.get("PROXY")}'
timeout = 5000
keepalive = 30
lb_strategy = 'p2'
log_level = 2
use_syslog = true
cert_refresh_delay = 240
bootstrap_resolvers = ['127.0.0.1:1']
ignore_system_dns = true
netprobe_timeout = 0
block_ipv6 = false
block_unqualified = true
block_undelegated = false
cache = true
cache_size = 4096
cache_min_ttl = 60
cache_max_ttl = 86400
cache_neg_min_ttl = 10
cache_neg_max_ttl = 600
"""
    names = ", ".join(f"'doh{i}'" for i in range(1, len(servers) + 1))
    out = head + f"server_names = [{names}]\n\n[static]\n"
    for i, (ip, host) in enumerate(servers, 1):
        out += f"  [static.'doh{i}']\n  stamp = '{stamp(ip, host)}'\n"
    return out


def has_ipv6_lo():
    """::1 on lo (the old script asked `ip -6 addr`; /proc says the same)."""
    text = read("/proc/net/if_inet6") or ""
    return any(x.split()[0] == "0" * 31 + "1" and x.split()[-1] == "lo"
               for x in text.splitlines() if x.split())


def dnsmasq_config():
    net = sorted(set(network_dns()))
    kill = "/".join(words("KILL_DOMAINS"))
    lines = ["# Written by the guard stand-in.", "port=53", "listen-address=127.0.0.1"]
    if has_ipv6_lo():
        lines.append("listen-address=::1")
    lines += ["bind-interfaces", "no-resolv", "no-poll", "no-hosts", "pid-file=",
              "domain-needed", "cache-size=4096", "edns-packet-max=1232", "log-facility=-",
              f"servers-file={LIB}/dnsmasq-geosite.conf"]
    for dom, dns in internal_rules():
        lines += [f"server=/{dom}/{d}" for d in dns.split(",")]
    for n in net:
        lines += [f"server=/{d}/{n}" for d in words("DIRECT_DOMAINS")]
        lines += [f"server=/{e}/{n}" for e in sorted(set(bootstrap_names())) if not is_ip(e)]
    if kill:
        lines += [f"server=/{kill}/{DOH}",
                  f"nftset=/{kill}/4#inet#{TABLE}#kill4,6#inet#{TABLE}#kill6"]
    lines += [f"server={DOH}"] if other_via_doh() else [f"server={n}" for n in net]
    lines = list(dict.fromkeys(lines))
    geo = ["# Written by the guard stand-in: DIRECT_GEOSITE."]
    for d in geosite_domains():
        geo += [f"server=/{d}/{n}" for n in net]
    return "\n".join(lines) + "\n", "\n".join(geo) + "\n"


def ids(kind, names):
    out = []
    for n in names:
        try:
            out.append(str(pwd.getpwnam(n).pw_uid if kind == "passwd" else grp.getgrnam(n).gr_gid))
        except KeyError:
            pass
    return ", ".join(out)


def uid(name):
    try:
        return str(pwd.getpwnam(name).pw_uid)
    except KeyError:
        return ""


def ruleset():
    users, groups = ids("passwd", words("ALLOW_USERS")), ids("group", words("ALLOW_GROUPS"))
    dnsuser, timesync = uid("dnsmasq"), uid("systemd-timesync")
    base = int(E.get("WG_MARK_BASE") or 51820)
    marks = ", ".join(str(base + i) for i in range(1, len(words("WG_CONNECTIONS")) + 1))
    targets = sorted(set(network_dns()))

    def j(xs, six):
        return ", ".join(x for x in xs if (":" in x) == six)
    d4, d6 = j(targets, False), j(targets, True)
    k4, k6 = j(words("KILL_CIDRS"), False), j(words("KILL_CIDRS"), True)
    a4, a6 = j(words("DIRECT_ALLOW"), False), j(words("DIRECT_ALLOW"), True)
    t = f"inet {TABLE}"
    out = [f"add table {t}"]
    for name, typ in (("dns4", "ipv4"), ("dns6", "ipv6"), ("killnet4", "ipv4"),
                      ("killnet6", "ipv6")):
        out.append(f"add set {t} {name} {{ type {typ}_addr; flags interval; }}")
    out += [f"add set {t} kill4 {{ type ipv4_addr; }}", f"add set {t} kill6 {{ type ipv6_addr; }}",
            f"add chain {t} block",
            f"add chain {t} output {{ type filter hook output priority filter; policy accept; }}",
            f"add chain {t} forward {{ type filter hook forward priority filter; policy accept; }}"]
    out += [f"flush chain {t} {c}" for c in ("block", "output", "forward")]
    out += [f"flush set {t} {s}" for s in ("dns4", "dns6", "killnet4", "killnet6")]
    for s, v in (("dns4", d4), ("dns6", d6), ("killnet4", k4), ("killnet6", k6)):
        if v:
            out.append(f"add element {t} {s} {{ {v} }}")
    out += [f'add rule {t} block limit rate 10/minute log prefix "netguard-block: " level info',
            f"add rule {t} block reject with icmpx type admin-prohibited",
            f"add rule {t} output oif lo accept"]
    fwd = E.get("BLOCK_FORWARD", "yes") == "yes"
    if E.get("KILL_SWITCH") == "domains":
        if users:
            out.append(f"add rule {t} output meta skuid {{ {users} }} accept")
        if groups:
            out.append(f"add rule {t} output meta skgid {{ {groups} }} accept")
        for f in ("ip daddr @kill4", "ip daddr @killnet4", "ip6 daddr @kill6",
                  "ip6 daddr @killnet6"):
            out.append(f"add rule {t} output {f} jump block")
            if fwd:
                out.append(f"add rule {t} forward {f} jump block")
    else:
        out.append(f"add rule {t} output ct state established,related accept")
        if marks:
            out.append(f"add rule {t} output meta mark {{ {marks} }} accept")
        out += [f"add rule {t} output ip daddr {{ {PRIV4} }} accept",
                f"add rule {t} output ip6 daddr {{ {PRIV6} }} accept",
                f"add rule {t} output meta l4proto ipv6-icmp accept",
                f"add rule {t} output udp sport 68 udp dport 67 accept"]
        if users:
            out.append(f"add rule {t} output meta skuid {{ {users} }} accept")
        if groups:
            out.append(f"add rule {t} output meta skgid {{ {groups} }} accept")
        if dnsuser:
            out += [f"add rule {t} output meta skuid {dnsuser} ip daddr @dns4 meta l4proto "
                    "{ tcp, udp } th dport 53 accept",
                    f"add rule {t} output meta skuid {dnsuser} ip6 daddr @dns6 meta l4proto "
                    "{ tcp, udp } th dport 53 accept"]
        if timesync:
            out.append(f"add rule {t} output meta skuid {timesync} udp dport 123 accept")
        if a4:
            out.append(f"add rule {t} output ip daddr {{ {a4} }} accept")
        if a6:
            out.append(f"add rule {t} output ip6 daddr {{ {a6} }} accept")
        out.append(f"add rule {t} output jump block")
        if fwd:
            out += [f"add rule {t} forward ct state established,related accept",
                    f"add rule {t} forward ip daddr {{ {PRIV4} }} accept",
                    f"add rule {t} forward ip6 daddr {{ {PRIV6} }} accept",
                    f'add rule {t} forward iifname "docker*" jump block',
                    f'add rule {t} forward iifname "br-*" jump block']
    return "\n".join(out) + "\n"


def render(lib):
    os.makedirs(lib, exist_ok=True)
    main, geo = dnsmasq_config()
    files = {"dnscrypt-proxy.toml": doh_config(), "dnsmasq.conf": main,
             "dnsmasq-geosite.conf": geo, "ruleset.nft": ruleset()}
    for name, text in files.items():
        with open(os.path.join(lib, name), "w") as f:
            f.write(text)
    return files


# ----- the commands -----

def sh(*cmd):
    return subprocess.run(cmd, capture_output=True).returncode


def applied():
    return os.path.exists(os.path.join(RUN, "applied"))


def write_resolv():
    orig = read(os.path.join(LIB, "resolv.conf.orig")) or ""
    search = [ln.split()[1:] for ln in orig.splitlines() if ln.split()[:1] == ["search"]]
    lines = ["# Written by netguard (netguard off gives DNS back to the network).",
             "nameserver 127.0.0.1", "nameserver ::1"]
    if search and search[-1]:
        lines.append("search " + " ".join(search[-1]))
    lines.append("options edns0 trust-ad")
    with open("/etc/resolv.conf", "w") as f:
        f.write("\n".join(lines) + "\n")


def refresh():
    render(LIB)
    if not applied():
        return 0
    if sh("nft", "-f", os.path.join(LIB, "ruleset.nft")):
        print("netguard: nft rejects the rules", file=sys.stderr)
        return 1
    for u in ("netguard-doh", "netguard-dns"):
        sh("systemctl", "restart", u)
    write_resolv()
    return 0


def on():
    os.makedirs(RUN, exist_ok=True)
    orig = os.path.join(LIB, "resolv.conf.orig")
    os.makedirs(LIB, exist_ok=True)
    if not os.path.exists(orig):
        with open(orig, "w") as f:
            f.write(read("/etc/resolv.conf") or "")
    render(LIB)
    if sh("nft", "-f", os.path.join(LIB, "ruleset.nft")):
        print("netguard: nft rejects the rules; nothing changed", file=sys.stderr)
        return 1
    open(os.path.join(RUN, "applied"), "w").close()
    return refresh()


def off():
    orig = read(os.path.join(LIB, "resolv.conf.orig"))
    if orig is not None:
        with open("/etc/resolv.conf", "w") as f:
            f.write(orig)
    for u in ("netguard-dns", "netguard-doh"):
        sh("systemctl", "stop", u)
    sh("nft", "delete", "table", "inet", TABLE)
    if applied():
        os.unlink(os.path.join(RUN, "applied"))
    return 0


def mode(value=None):
    path = os.path.join(LIB, "mode")
    if value is None:
        return (read(path) or "off").strip()
    os.makedirs(LIB, exist_ok=True)
    with open(path, "w") as f:
        f.write(value + "\n")


def main(argv):
    cmd = argv[0] if argv else "status"
    if cmd == "on":
        rc = on()
        if rc == 0:
            mode("on")
            print("netguard is on (and stays on after a reboot)")
        return rc
    if cmd == "off":
        print("netguard is off")
        return off()
    if cmd == "disable":
        off()
        mode("off")
        return 0
    if cmd == "keep":
        mode("on")
        return 0
    if cmd == "boot":
        return on() if mode() == "on" else off()
    if cmd == "refresh":
        return refresh()
    if cmd == "render":
        render(LIB)
        return 0
    if cmd == "status":
        print("netguard: " + ("ON" if applied() else "OFF") + f" (mode {mode()})")
        return 0
    print("usage: netguard on|off|disable|keep|boot|refresh|render|status", file=sys.stderr)
    return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
