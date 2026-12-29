"""Which route takes a host, worked out from the state the way the core checks routes.

`doctor` uses it to tell a route that sends a host direct from a request that got lost. What
cannot be worked out here (a missing geo file, a category with an attribute) counts as no match.
"""
import functools
import ipaddress
import os
import re

from proxyctl import geo, match


def _address(host):
    try:
        return ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return None


def _name_matches(kind, value, host):
    value = value.lower()
    if kind == match.DOMAIN:
        return host == value or host.endswith("." + value)
    if kind == match.FULL:
        return host == value
    if kind == match.KEYWORD:
        return value in host
    return False


def _regexp(pattern, host):
    try:
        return re.search(pattern, host) is not None
    except re.error:      # Go's syntax differs a little
        return False


@functools.lru_cache(maxsize=32)      # doctor asks about several hosts, and the files are big
def _geosite(path, name, _mtime):
    try:
        return geo.geosite_domains(path, name)
    except geo.GeoError:
        return []


def _in_geosite(path, name, host):
    entries = _geosite(path, name, os.stat(path).st_mtime_ns) if os.path.exists(path) else []
    return any(_regexp(v, host) if kind == match.REGEXP else _name_matches(kind, v, host)
               for kind, v in entries)


def _in_geoip(path, code, ip):
    other = code.startswith("!")
    try:
        nets = [ipaddress.ip_network(c) for c in geo.geoip_cidrs(path, code.lstrip("!"))]
    except geo.GeoError:
        return False
    return any(ip.version == n.version and ip in n for n in nets) != other


def _matches(m, host, ip, geo_dir):
    if m.is_domain:
        if ip is not None:
            return False
        if m.kind == match.GEOSITE:
            return _in_geosite(os.path.join(geo_dir, geo.file_name(m.kind, m.source)), m.value,
                               host)
        if m.kind == match.REGEXP:
            return _regexp(m.value, host)
        return _name_matches(m.kind, m.value, host)
    if ip is None:        # the core does not look names up for its routes
        return False
    if m.kind == match.GEOIP:
        return _in_geoip(os.path.join(geo_dir, geo.file_name(m.kind, m.source)), m.value, ip)
    n = ipaddress.ip_network(m.value)
    return ip.version == n.version and ip in n


def route_for(state, host, geo_dir):
    """(number, Route) of the route that takes a host on the main port, or None."""
    host = host.lower().rstrip(".")
    ip = _address(host)
    numbered = list(enumerate(state.routes, 1))
    for i, r in ([x for x in numbered if x[1].always] + [x for x in numbered if not x[1].always]):
        if any(_matches(match.parse(t), host, ip, geo_dir) for t in r.match):
            return i, r
    return None
