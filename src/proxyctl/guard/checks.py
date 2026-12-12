"""`guard check`: a few real requests that prove guard works.

Direct connections are tried as the user `nobody`, who is never allowed out. Only verdicts are
printed, never addresses the DNS handed out.
"""
import socket
import urllib.parse
import urllib.request

from proxyctl import match
from proxyctl.guard.env import full_tunnel_warnings
from proxyctl.guard.plan import DOH

CONNECT = ("import socket, sys\n"
           "s = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=5)\n"
           "s.close()\n")


def direct_works(platform, host, port):
    """True if `nobody` can open a TCP connection to host:port without the proxy."""
    rc, _ = platform.run(["runuser", "-u", "nobody", "--", "python3", "-I", "-c", CONNECT,
                          host, str(port)], timeout=15)
    return rc == 0


def resolve(name):
    """IPv4 addresses the system resolver gives for a name (through guard's DNS), or []."""
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, 443, socket.AF_INET,
                                                           socket.SOCK_STREAM)})
    except (OSError, UnicodeError):
        return []


def through_proxy(proxy_address, proxy_port, url, timeout=15):
    host = f"[{proxy_address}]" if ":" in proxy_address else proxy_address
    proxy = f"http://{host}:{proxy_port}"
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({"http": proxy,
                                                                      "https": proxy}))
    try:
        with opener.open(url, timeout=timeout) as r:
            return 200 <= r.status < 400
    except OSError:
        return False


def run(ctx, policy, plan, port=443):
    """[(ok, text)] for the guard that is on."""
    out = []
    plat = ctx.platform
    kill_names = [match.parse(t).value for t in policy["kill"]
                  if match.parse(t).kind in (match.DOMAIN, match.FULL)][:2]
    if plan.kill_switch == "domains":
        if not kill_names:
            out.append((None, "the kill list has no plain names to try (only geosite or CIDRs)"))
        for name in kill_names:
            addrs = resolve(name)
            if not addrs:
                out.append((False, f"{name} does not resolve (normal when the proxy is down)"))
                continue
            out.append((True, f"{name} resolves (DoH through the proxy)"))
            if direct_works(plat, addrs[0], port):
                out.append((False, f"a direct connection to {name} got through"))
            else:
                out.append((True, f"direct connections to {name} are blocked"))
    else:
        target = plan.doh[0][0] if plan.doh else "1.1.1.1"
        if direct_works(plat, target, port):
            out.append((False, "a direct connection to the internet got through"))
        else:
            out.append((True, "direct connections to the internet are blocked"))
    probe = ctx.settings.core.probe_url
    if through_proxy(policy["proxy"]["address"], policy["proxy"]["port"], probe):
        out.append((True, "the proxy works"))
    else:
        out.append((False, "the proxy does not answer (is the core, or v2rayN, up?)"))
    host = urllib.parse.urlsplit(probe).hostname or ""
    if host and not host.replace(".", "").isdigit():
        e, ups, _why = plan.which(host)
        how = "DoH through the proxy" if ups == [DOH] else "the network's DNS"
        if resolve(host):
            out.append((True, f"{host} resolves ({how})"))
        else:
            out.append((False, f"{host} does not resolve ({how})"))
    out += [(None, text) for text in full_tunnel_warnings(ctx.paths, plat)]
    return out
