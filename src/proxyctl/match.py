"""Matchers: the one syntax routes, DNS rules and the kill list share.

    geosite:NAME          a category of the default geo source
    geosite:SOURCE:NAME   a category of an added geo source
    geoip:CC              an address list of the default source (geoip:SOURCE:CC for another)
    domain:NAME           the name and its subdomains; a bare name means this
    full:NAME             exactly this name
    keyword:WORD          names that contain the word (routes only)
    regexp:RE             names that match (routes only)
    a CIDR or address     192.0.2.0/24, 2001:db8::/32, 198.51.100.7

Pure: parsing and validation only. How a core writes a matcher is the core's business.
"""
import ipaddress
import re
from dataclasses import dataclass

GEOSITE, GEOIP, DOMAIN, FULL, KEYWORD, REGEXP, CIDR = (
    "geosite", "geoip", "domain", "full", "keyword", "regexp", "cidr")

# Which kinds each place takes.
ROUTE = frozenset({GEOSITE, GEOIP, DOMAIN, FULL, KEYWORD, REGEXP, CIDR})
DNS = frozenset({GEOSITE, DOMAIN, FULL})
KILL = frozenset({GEOSITE, DOMAIN, FULL, CIDR})
DOMAIN_KINDS = frozenset({GEOSITE, DOMAIN, FULL, KEYWORD, REGEXP})
IP_KINDS = frozenset({GEOIP, CIDR})

_HOST = re.compile(r"(?=.{1,253}$)[\w-]+(\.[\w-]+)*\.?", re.UNICODE)
_SOURCE = re.compile(r"[a-z0-9][a-z0-9_-]{0,31}")
_CATEGORY = re.compile(r"!?[A-Za-z0-9][A-Za-z0-9_.!-]*(@!?[A-Za-z0-9_-]+)*")

HELP = ("say geosite:NAME, geosite:SOURCE:NAME, geoip:CC, domain:NAME, full:NAME, "
        "keyword:WORD, regexp:RE or a CIDR")


class BadMatch(ValueError):
    """A matcher that cannot be read or is not allowed here. Safe to print."""


@dataclass(frozen=True)
class Matcher:
    kind: str
    value: str
    source: str | None = None   # geo source name for geosite/geoip; None is the default one

    def __str__(self):
        if self.kind == CIDR:
            return self.value
        if self.source:
            return f"{self.kind}:{self.source}:{self.value}"
        return f"{self.kind}:{self.value}"

    @property
    def is_domain(self):
        return self.kind in DOMAIN_KINDS


def _cidr(text):
    try:
        net = ipaddress.ip_network(text, strict=False)
    except ValueError:
        return None
    return str(net) if "/" in text else str(net.network_address)


def parse(text):
    """Read one matcher; a bare host name means domain:NAME."""
    if not isinstance(text, str) or not text.strip():
        raise BadMatch("an empty matcher")
    text = text.strip()
    kind, sep, rest = text.partition(":")
    kind = kind.lower()
    if sep and kind in (GEOSITE, GEOIP):
        source, _, value = rest.rpartition(":")
        if source and not _SOURCE.fullmatch(source):
            raise BadMatch(f"{text}: '{source}' is not a geo source name")
        if not value or not _CATEGORY.fullmatch(value):
            raise BadMatch(f"{text}: bad {kind} name")
        if source == "default":
            source = ""
        return Matcher(kind, value.lower() if kind == GEOIP else value, source or None)
    if sep and kind in (DOMAIN, FULL):
        if not _HOST.fullmatch(rest):
            raise BadMatch(f"{text}: bad name")
        return Matcher(kind, rest.rstrip(".").lower())
    if sep and kind == KEYWORD:
        if not rest or any(c.isspace() for c in rest):
            raise BadMatch(f"{text}: bad keyword")
        return Matcher(kind, rest)
    if sep and kind == REGEXP:
        try:
            re.compile(rest)
        except re.error:
            raise BadMatch(f"{text}: bad regular expression") from None
        if not rest:
            raise BadMatch(f"{text}: empty regular expression")
        return Matcher(kind, rest)
    cidr = _cidr(text)
    if cidr:
        return Matcher(CIDR, cidr)
    if not sep and "." in text and _HOST.fullmatch(text):
        return Matcher(DOMAIN, text.rstrip(".").lower())
    raise BadMatch(f"{text}: {HELP}")


def check(texts, allowed, where=None):
    """Validate a list of matchers for one place (ROUTE, DNS or KILL); return their canonical
    text. Raises model-friendly BadMatch with `where` in front."""
    if not isinstance(texts, list) or not texts:
        raise BadMatch(f"{where + ': ' if where else ''}needs at least one matcher")
    out = []
    for t in texts:
        try:
            m = parse(t)
        except BadMatch as e:
            raise BadMatch(f"{where + ': ' if where else ''}{e}") from None
        if m.kind not in allowed:
            raise BadMatch(f"{where + ': ' if where else ''}{m}: {m.kind} is not allowed here")
        s = str(m)
        if s not in out:
            out.append(s)
    return out


def dns_key(text):
    """What a DNS rule claims: domain:NAME and full:NAME are the same name."""
    m = parse(text)
    if m.kind in (DOMAIN, FULL):
        return ("name", m.value)
    return (m.kind, m.source, m.value)


def split(texts):
    """(domain matchers, address matchers) of a canonical list, order kept."""
    ms = [parse(t) for t in texts]
    return [m for m in ms if m.is_domain], [m for m in ms if not m.is_domain]


def sources(texts):
    """Geo sources a list of matchers needs ("default" for plain geosite:/geoip:)."""
    out = set()
    for t in texts:
        m = parse(t)
        if m.kind in (GEOSITE, GEOIP):
            out.add(m.source or "default")
    return out
