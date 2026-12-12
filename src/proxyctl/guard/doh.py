"""dnscrypt-proxy's configuration from a GuardPlan: DNS over HTTPS through the proxy, nothing
else. Pure.

The servers are given as static stamps that carry the IP address, so dnscrypt-proxy never has
to look up a name of its own (the bootstrap resolver is a dead address on purpose).
"""
import base64
import struct

from proxyctl.guard.plan import DOH_PORT

FILE = "dnscrypt-proxy.toml"


def stamp(ip, host, path="/dns-query"):
    """A DoH server stamp (sdns://) for an address and its TLS name."""
    def lp(s):
        b = s.encode()
        return bytes([len(b)]) + b

    addr = f"[{ip}]" if ":" in ip and not ip.startswith("[") else ip
    raw = b"\x02" + struct.pack("<Q", 0) + lp(addr) + b"\x00" + lp(host) + lp(path)
    return "sdns://" + base64.urlsafe_b64encode(raw).decode().rstrip("=")


def render(p):
    names = [f"doh{i}" for i in range(1, len(p.doh) + 1)]
    out = [
        "# Written by proxyctl guard; generated from config.toml.",
        f"listen_addresses = ['127.0.0.1:{DOH_PORT}']",
        "max_clients = 512",
        "ipv4_servers = true",
        "ipv6_servers = false",
        "dnscrypt_servers = false",
        "doh_servers = true",
        "require_dnssec = false",
        "require_nolog = false",
        "require_nofilter = false",
        "force_tcp = false",
        f"proxy = 'socks5://{p.proxy}'",
        "timeout = 5000",
        "keepalive = 30",
        "lb_strategy = 'p2'",
        "log_level = 2",
        "use_syslog = true",
        "cert_refresh_delay = 240",
        "bootstrap_resolvers = ['127.0.0.1:1']",
        "ignore_system_dns = true",
        "netprobe_timeout = 0",
        "block_ipv6 = false",
        "block_unqualified = true",
        "block_undelegated = false",
        "cache = true",
        "cache_size = 4096",
        "cache_min_ttl = 60",
        "cache_max_ttl = 86400",
        "cache_neg_min_ttl = 10",
        "cache_neg_max_ttl = 600",
        "server_names = [" + ", ".join(f"'{n}'" for n in names) + "]",
        "",
        "[static]",
    ]
    for n, (ip, host) in zip(names, p.doh, strict=False):
        out += [f"  [static.'{n}']", f"  stamp = '{stamp(ip, host)}'"]
    return "\n".join(out) + "\n"
