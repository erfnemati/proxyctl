"""Presets: ready-made direct routes, DNS rules, geo sources and kill entries, as data.

Each preset is a TOML file in data/presets/. Nothing in proxyctl is tied to a region or a
service until one is applied (`preset apply` or `init --preset`). Applying only adds: what is
there already (a route, a DNS name, a kill entry) is left as it is, so applying twice changes
nothing but the geo files.

    description = "..."
    kill = ["domain:...", "192.0.2.0/24"]          # optional
    [geo]                                          # optional
    source = "name"                                # "default" replaces the default geo files
    geosite = "https://..."                        # release files with a published SHA-256
    geoip = "https://..."
    [[route]]                                      # match, via, always
    [[dns]]                                        # match, via
"""
import os
import tomllib
from dataclasses import dataclass, field

from proxyctl import match
from proxyctl.model import GEO_SOURCE_RE, DnsRule, Invalid, Route

DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "presets")


class PresetError(ValueError):
    """A preset that does not exist or cannot be read. Safe to print."""


@dataclass
class Preset:
    name: str
    description: str
    source: str | None = None
    geosite: str | None = None
    geoip: str | None = None
    routes: list = field(default_factory=list)
    dns: list = field(default_factory=list)
    kill: list = field(default_factory=list)

    def to_dict(self):
        return {"name": self.name, "description": self.description,
                "geo": {"source": self.source, "geosite": self.geosite, "geoip": self.geoip}
                if self.source else None,
                "routes": [r.to_dict() for r in self.routes],
                "dns": [r.to_dict() for r in self.dns], "kill": list(self.kill)}


def names():
    return sorted(f[:-len(".toml")] for f in os.listdir(DIR) if f.endswith(".toml"))


def load(name):
    if name not in names():
        raise PresetError(f"no preset named {name} (one of: {', '.join(names())})")
    try:
        with open(os.path.join(DIR, name + ".toml"), "rb") as f:
            return from_dict(name, tomllib.load(f))
    except (OSError, tomllib.TOMLDecodeError, Invalid, match.BadMatch) as e:
        raise PresetError(f"preset {name} cannot be read: {e}") from None


def from_dict(name, d):
    where = f"preset {name}"
    extra = set(d) - {"description", "geo", "route", "dns", "kill"}
    if extra:
        raise PresetError(f"{where}: unknown key(s): {', '.join(sorted(extra))}")
    p = Preset(name, str(d.get("description") or ""))
    geo = d.get("geo")
    if geo is not None:
        if set(geo) - {"source", "geosite", "geoip"} or \
                not GEO_SOURCE_RE.fullmatch(str(geo.get("source", ""))):
            raise PresetError(f"{where}: [geo] needs source, geosite and geoip")
        p.source, p.geosite, p.geoip = geo["source"], geo.get("geosite"), geo.get("geoip")
    p.routes = [Route.from_dict(r, f"{where} route") for r in d.get("route", [])]
    p.dns = [DnsRule.from_dict(r, f"{where} dns") for r in d.get("dns", [])]
    if d.get("kill"):
        p.kill = match.check(d["kill"], match.KILL, where)
    return p


def needed(preset):
    """{kind: categories} the preset's geo files must have."""
    out = {"geosite": [], "geoip": []}
    if preset.source is None:
        return out
    if preset.source == "default":       # every core config reads these two
        out = {"geosite": ["private"], "geoip": ["private"]}
    for texts in [r.match for r in preset.routes] + [r.match for r in preset.dns] + [preset.kill]:
        for t in texts:
            m = match.parse(t)
            if m.kind in (match.GEOSITE, match.GEOIP) and (m.source or "default") == preset.source:
                if m.value not in out[m.kind]:
                    out[m.kind].append(m.value)
    return out


def add_rules(state, preset):
    """Add the preset's routes, DNS rules and kill entries that are not there yet. Returns
    lines saying what was added (none: nothing was)."""
    lines = []
    for r in preset.routes:
        if any(set(x.match) == set(r.match) and x.via == r.via and x.always == r.always
               for x in state.routes):
            continue
        state.routes.append(Route(list(r.match), r.via, r.always))
        lines.append(f"route added: {', '.join(r.match)} -> {r.via}")
    taken = {match.dns_key(m) for rule in state.dns for m in rule.match}
    for rule in preset.dns:
        new = [m for m in rule.match if match.dns_key(m) not in taken]
        if new:
            state.dns.append(DnsRule(new, rule.via))
            taken |= {match.dns_key(m) for m in new}
            lines.append(f"DNS rule added: {', '.join(new)} -> {rule.via}")
    kill = [k for k in preset.kill if k not in state.kill]
    if kill:
        state.kill += kill
        lines.append(f"added to the kill list: {len(kill)} entries (proxyctl guard kill list)")
    return lines
