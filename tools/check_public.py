#!/usr/bin/env python3
"""Check that nothing private is about to be published.

The repository is public. Examples, fixtures and docs may only use example.com (and the other
reserved names) and the documentation address ranges 192.0.2.0/24, 198.51.100.0/24 and
203.0.113.0/24. This script looks through every file git would commit for:

- IPv4 addresses outside the documentation ranges (a few well-known public resolvers, loopback
  and whole private networks such as 10.0.0.0/8 are fine);
- e-mail addresses and URL or share-link hosts that are not reserved or well-known public
  services;
- UUIDs that look real (fixtures use ones like 11111111-2222-3333-4444-555555555555);
- any entry of an optional deny list kept outside the repository: one case-insensitive term per
  line in $PROXYCTL_DENY_LIST or ~/.config/proxyctl/public-deny.txt. Matches are reported by
  entry number only, so the private term itself is never printed.

A line that must keep such a value says `public-ok` somewhere on it. Exit status: 0 clean,
1 findings, 2 usage error.
"""
import ipaddress
import os
import re
import subprocess
import sys

ALLOWED_HOSTS = {  # public-ok
    "api.github.com", "github.com", "objects.githubusercontent.com", "raw.githubusercontent.com",
    "www.gstatic.com", "cachefly.cachefly.net", "cloudflare-dns.com", "dns.google",
    "xtls.github.io", "deb.debian.org", "security.debian.org", "pypi.org", "docs.python.org",
    "www.debian.org", "keepachangelog.com", "semver.org", "opensource.org", "docs.astral.sh",
    "download.docker.com", "gitlab.com", "api.anthropic.com", "registry-1.docker.io",
    "platform.claude.com", "www.python.org", "localhost",
}
ALLOWED_SUFFIXES = (".example.com", ".example.org", ".example.net",  # public-ok
                    ".example", ".test", ".invalid", ".localhost", ".local", ".lan", ".internal")
RESERVED = {"example.com", "example.org", "example.net"}  # public-ok
PUBLIC_IPS = {"1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112",  # public-ok
              "0.0.0.0", "255.255.255.255"}
DOC_NETS = [ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24")]
SKIP_SUFFIXES = (".png", ".jpg", ".gif", ".ico", ".zip", ".gz", ".dat", ".db", ".deb")

IPV4 = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d{1,3}){3})(?:/(\d{1,2}))?(?![\w.]*\d)")
EMAIL = re.compile(r"[\w.+-]+@([A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+)")
URL = re.compile(r"\b[a-z][a-z0-9+.-]*://(?:[^/\s@'\"`<>]*@)?"
                 r"(\[[0-9a-fA-F:]+\]|[^/:\s'\"`<>?#)\]]+)")
UUID = re.compile(r"\b[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}\b")


def host_ok(host):
    host = host.lower().rstrip(".")
    if host in ALLOWED_HOSTS or host in RESERVED or host.endswith(ALLOWED_SUFFIXES):
        return True
    if not re.search(r"[a-z]", host) or "{" in host or "$" in host or "%" in host:
        return ip_ok(host.strip("[]"), None)  # an address, or a template
    return "." not in host  # a bare word: a placeholder such as HOST or the name of a service


def ip_ok(text, prefix):
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        return True  # not an address after all (e.g. a version number like 300.1.2.3)
    if ip.version == 6:
        return ip.is_loopback or ip in ipaddress.ip_network("2001:db8::/32") or ip.is_private
    if text in PUBLIC_IPS or ip.is_loopback or any(ip in n for n in DOC_NETS):
        return True
    if prefix is not None and int(prefix) <= 1:
        return True  # everything, or half of everything: what a full tunnel routes
    if prefix is not None:
        try:
            net = ipaddress.ip_network(f"{text}/{prefix}")  # strict: host bits must be zero
        except ValueError:
            return False
        # A whole special-purpose network (10.0.0.0/8, 169.254.0.0/16...) names no machine.
        return net.prefixlen <= 16 and (net.is_private or net.is_multicast or net.is_reserved
                                        or net.is_link_local
                                        or net.subnet_of(ipaddress.ip_network("100.64.0.0/10")))
    return False


def uuid_ok(u):
    return all(len(set(g.lower())) == 1 for g in u.split("-"))


def deny_terms():
    path = os.environ.get("PROXYCTL_DENY_LIST") or os.path.expanduser(
        "~/.config/proxyctl/public-deny.txt")
    try:
        with open(path, encoding="utf-8") as f:
            return [t.strip().lower() for t in f if t.strip() and not t.startswith("#")]
    except FileNotFoundError:
        return []


def check_line(line, deny):
    if "public-ok" in line:
        return []
    found = []
    low = line.lower()
    for i, term in enumerate(deny, 1):
        if term in low:
            found.append(f"deny-list entry {i}")
    for m in IPV4.finditer(line):
        if not ip_ok(m.group(1), m.group(2)):
            found.append(f"address {m.group(0)}")
    for m in EMAIL.finditer(line):
        if not host_ok(m.group(1)) and not m.group(1).lower().endswith(("noreply.github.com",)):
            found.append(f"e-mail domain {m.group(1)}")
    for m in URL.finditer(line):
        if not host_ok(m.group(1)):
            found.append(f"host {m.group(1)}")
    for m in UUID.finditer(line):
        if not uuid_ok(m.group(0)):
            found.append("a UUID that looks real")
    return found


def files(root):
    out = subprocess.run(["git", "ls-files", "-co", "--exclude-standard", "-z"], cwd=root,
                         capture_output=True, check=True).stdout
    return [f for f in out.decode().split("\0") if f]


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    paths = argv or files(root)
    deny = deny_terms()
    bad = 0
    for rel in paths:
        path = os.path.join(root, rel)
        if rel.endswith(SKIP_SUFFIXES) or not os.path.isfile(path):
            continue
        try:
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        except UnicodeDecodeError:
            continue
        for n, line in enumerate(lines, 1):
            for why in check_line(line, deny):
                print(f"{rel}:{n}: {why}")
                bad += 1
    if bad:
        print(f"check_public: {bad} finding(s); use example.com and the documentation ranges")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
