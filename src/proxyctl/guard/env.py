"""What the machine looks like now, for the guard plan: the network's DNS servers, the VPN
connections that are up, user and group ids, the proxy servers' names and geosite lists.

Everything that runs a command goes through the platform, so tests can fake it.
"""
import grp
import json
import os
import pwd

from proxyctl import geo
from proxyctl.guard.plan import Env, geosite_needed

RESOLV_MARK = "# Written by proxyctl guard"
OURS = ("127.0.0.1", "::1")


def has_nm(platform):
    return bool(platform.which("nmcli")) and platform.run(["nmcli", "-t", "general",
                                                           "status"])[0] == 0


def nm_network_dns(platform):
    """DNS servers of NetworkManager's ethernet, wifi and modem devices that are up (not of
    VPNs, which have their own resolvers in config.toml)."""
    rc, out = platform.run(["nmcli", "-t", "-f", "GENERAL.TYPE,GENERAL.STATE,IP4.DNS,IP6.DNS",
                            "device", "show"])
    if rc != 0:
        return []
    servers, typ, up = [], "", False
    for line in out.splitlines():
        key, _, value = line.partition(":")
        if key == "GENERAL.TYPE":
            typ = value
        elif key == "GENERAL.STATE":
            up = value.startswith("100")
        elif key.startswith(("IP4.DNS", "IP6.DNS")) and up and typ in ("ethernet", "wifi", "gsm",
                                                                       "cdma"):
            servers.append(value.replace("\\:", ":"))
    return servers


def nameservers(text):
    out = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 2 and parts[0] == "nameserver" and parts[1] not in OURS:
            out.append(parts[1])
    return out


def read(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return f.read()
    except OSError:
        return None


def resolv_record(paths):
    return os.path.join(paths.guard, "resolv.conf.orig")


def file_network_dns(paths):
    """Nameservers from the resolv.conf recorded before guard took it over, or the current one
    when it is not guard's own."""
    text = read(resolv_record(paths))
    if text is None:
        text = read(paths.resolv_conf) or ""
        if RESOLV_MARK in text:
            return []
    return nameservers(text)


def active_connections(platform):
    rc, out = platform.run(["nmcli", "-t", "-f", "NAME", "connection", "show", "--active"])
    return [line.replace("\\:", ":") for line in out.splitlines() if line] if rc == 0 else []


def config_server_names(cfg):
    """Server addresses in a core config's outbounds (Xray, and sing-box's `server`)."""
    names = []
    for o in (cfg.get("outbounds") or []) if isinstance(cfg, dict) else []:
        if not isinstance(o, dict):
            continue
        s = o.get("settings") or {}
        for key in ("vnext", "servers"):
            for srv in s.get(key) or []:
                if isinstance(srv, dict) and isinstance(srv.get("address"), str):
                    names.append(srv["address"])
        for d in (s, o):
            for key in ("address", "server"):
                if isinstance(d.get(key), str):
                    names.append(d[key])
    return names


def state_server_names(state):
    names = []
    for c in state.connections if state is not None else []:
        if c.endpoint is not None:
            names.append(c.endpoint.address)
        else:
            names += config_server_names({"outbounds": c.raw or []})
    return names


def wireguard_endpoints(paths, connections):
    """Endpoint host names of NetworkManager WireGuard connections (from their keyfiles)."""
    d = paths.under("etc/NetworkManager/system-connections")
    want, out = set(connections), []
    try:
        files = sorted(os.listdir(d))
    except OSError:
        return out
    for f in files:
        text = read(os.path.join(d, f)) or ""
        lines = [ln.strip() for ln in text.splitlines()]
        if not any(ln == f"id={c}" for c in want for ln in lines):
            continue
        for ln in lines:
            if ln.startswith("endpoint="):
                host = ln[len("endpoint="):].rsplit(":", 1)[0].strip("[]")
                if host:
                    out.append(host)
    return out


def ipv6_lo():
    text = read("/proc/net/if_inet6")
    if text is None:
        return False
    return any(line.split()[0] == "0" * 31 + "1" and line.split()[-1] == "lo"
               for line in text.splitlines() if line.split())


def _uid(name):
    try:
        return pwd.getpwnam(name).pw_uid
    except KeyError:
        return None


def gather(paths, platform, policy, state=None):
    """An Env for a policy. `state` gives the managed connections' server names (None when
    state.json cannot be read, for example at boot with a broken file)."""
    env = Env()
    nm = has_nm(platform)
    if policy["dns"]["network_servers"] == "auto":
        env.network_servers = nm_network_dns(platform) if nm else []
        if not env.network_servers:
            env.network_servers = file_network_dns(paths)
    if nm:
        env.active_connections = active_connections(platform)
    for u in policy["allow_users"]:
        uid = _uid(u)
        if uid is not None:
            env.uids[u] = uid
    for g in policy["allow_groups"]:
        try:
            env.gids[g] = grp.getgrnam(g).gr_gid
        except KeyError:
            pass
    for user in ("dnsmasq", "nobody"):
        if _uid(user) is not None:
            env.dns_user, env.dns_uid = user, _uid(user)
            break
    else:
        env.dns_user, env.dns_uid = None, None
    env.ntp_uid = _uid("systemd-timesync")
    names = state_server_names(state)
    for path in policy["external_configs"]:
        text = read(path)
        if text is None:
            env.notes.append(f"can't read {path} (guard.external_configs)")
            continue
        try:
            names += config_server_names(json.loads(text))
        except ValueError:
            env.notes.append(f"{path} is not JSON (guard.external_configs)")
    names += wireguard_endpoints(paths, policy["wireguard"]["connections"])
    env.bootstrap = list(dict.fromkeys(n for n in names if n))
    for source, cat in geosite_needed(policy):
        path = os.path.join(paths.geo, geo.file_name("geosite", source))
        try:
            env.geosite[(source, cat)] = geo.geosite_domains(path, cat)
        except geo.GeoError:
            pass
    env.ipv6_lo = ipv6_lo()
    return env
